"""Regression tests for the security-audit hardening.

Covers:
  * cloakserve proxy-credential redaction (status endpoint + logs)
  * cloakserve optional shared-secret auth (CLOAKSERVE_AUTH_TOKEN)
  * download checksum verification failing CLOSED on missing/absent SHA256SUMS
  * _fetch_checksums skipping non-checksum (HTML) bodies and falling through mirrors
  * version-tag validation (is_safe_version_tag) blocking injection-shaped tags
"""

import asyncio
import importlib.machinery
import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

aiohttp = pytest.importorskip("aiohttp", reason="cloakserve requires aiohttp (install with .[serve])")

import cloakbrowser.config as config
import cloakbrowser.download as download
from cloakbrowser.config import get_archive_name, is_safe_version_tag

# Load cloakserve as a module from bin/ (no .py extension), same trick as test_cloakserve.
_bin_path = str(Path(__file__).resolve().parents[1] / "bin" / "cloakserve")
_loader = importlib.machinery.SourceFileLoader("cloakserve", _bin_path)
_spec = importlib.util.spec_from_file_location("cloakserve", _bin_path, loader=_loader)
_mod = importlib.util.module_from_spec(_spec)
sys.modules["cloakserve"] = _mod
_loader.exec_module(_mod)


# ---------------------------------------------------------------------------
# Proxy credential redaction
# ---------------------------------------------------------------------------


class TestRedactProxy:
    @pytest.mark.parametrize("raw, expected", [
        ("socks5://user:secretpass@1.2.3.4:1080", "socks5://***@1.2.3.4:1080"),
        ("http://bob:hunter2@proxy:8080", "http://***@proxy:8080"),
        ("https://u:p@host", "https://***@host"),
        ("user:pw@host:3128", "***@host:3128"),  # bare (no scheme)
    ])
    def test_credentials_are_masked(self, raw, expected):
        redacted = _mod._redact_proxy(raw)
        assert redacted == expected
        assert "secretpass" not in (redacted or "")
        assert "hunter2" not in (redacted or "")
        assert "pw" not in (redacted or "") or expected.endswith("host:3128")

    @pytest.mark.parametrize("raw", [
        None,
        "http://proxy:8080",        # no credentials
        "socks5://10.0.0.1:1080",
    ])
    def test_credentialless_unchanged(self, raw):
        assert _mod._redact_proxy(raw) == raw

    def test_handle_root_redacts_proxy(self):
        """GET / must not leak inline proxy credentials of active sessions."""
        fake_proc = SimpleNamespace(poll=lambda: None, pid=4242)
        cp = _mod.ChromeProcess(
            seed="seed1",
            process=fake_proc,
            cdp_port=5100,
            user_data_dir="/tmp/x",
            timezone=None,
            locale=None,
            proxy="http://alice:topsecret@proxy.internal:8080",
        )
        pool = _mod.ChromePool(binary="/fake/chrome", global_args=[], headless=True,
                               data_dir="/tmp/test-cloakserve")
        pool._processes = {"seed1": cp}
        pool._connections = {"seed1": 1}

        request = SimpleNamespace(app={"pool": pool})
        response = asyncio.run(_mod.handle_root(request))
        payload = json.loads(response.text)

        proxy_field = payload["processes"]["seed1"]["proxy"]
        assert proxy_field == "http://***@proxy.internal:8080"
        assert "topsecret" not in response.text


# ---------------------------------------------------------------------------
# Optional shared-secret auth
# ---------------------------------------------------------------------------


async def _ok_handler(_request):
    return _mod.web.Response(text="OK")


def _fake_request(headers=None, query_string="", path="/"):
    return SimpleNamespace(headers=headers or {}, query_string=query_string, path=path)


class TestAuthMiddleware:
    def test_disabled_by_default_allows_all(self, monkeypatch):
        monkeypatch.delenv(_mod.AUTH_TOKEN_ENV, raising=False)
        resp = asyncio.run(_mod.auth_middleware(_fake_request(), _ok_handler))
        assert resp.text == "OK"

    def test_missing_token_rejected_when_enabled(self, monkeypatch):
        monkeypatch.setenv(_mod.AUTH_TOKEN_ENV, "s3cr3t")
        resp = asyncio.run(_mod.auth_middleware(_fake_request(), _ok_handler))
        assert resp.status == 401

    def test_wrong_token_rejected(self, monkeypatch):
        monkeypatch.setenv(_mod.AUTH_TOKEN_ENV, "s3cr3t")
        req = _fake_request(headers={"Authorization": "Bearer nope"})
        resp = asyncio.run(_mod.auth_middleware(req, _ok_handler))
        assert resp.status == 401

    def test_bearer_header_accepted(self, monkeypatch):
        monkeypatch.setenv(_mod.AUTH_TOKEN_ENV, "s3cr3t")
        req = _fake_request(headers={"Authorization": "Bearer s3cr3t"})
        resp = asyncio.run(_mod.auth_middleware(req, _ok_handler))
        assert resp.text == "OK"

    def test_x_cloak_token_header_accepted(self, monkeypatch):
        monkeypatch.setenv(_mod.AUTH_TOKEN_ENV, "s3cr3t")
        req = _fake_request(headers={"X-Cloak-Token": "s3cr3t"})
        resp = asyncio.run(_mod.auth_middleware(req, _ok_handler))
        assert resp.text == "OK"

    def test_query_token_accepted(self, monkeypatch):
        monkeypatch.setenv(_mod.AUTH_TOKEN_ENV, "s3cr3t")
        req = _fake_request(query_string="fingerprint=1&token=s3cr3t")
        resp = asyncio.run(_mod.auth_middleware(req, _ok_handler))
        assert resp.text == "OK"

    def test_token_query_suffix_propagated_when_enabled(self, monkeypatch):
        monkeypatch.setenv(_mod.AUTH_TOKEN_ENV, "s3cr3t")
        req = _fake_request(query_string="fingerprint=1&token=s3cr3t")
        assert _mod._token_query_suffix(req) == "?token=s3cr3t"

    def test_token_query_suffix_empty_without_token(self, monkeypatch):
        monkeypatch.setenv(_mod.AUTH_TOKEN_ENV, "s3cr3t")
        req = _fake_request(query_string="fingerprint=1")
        assert _mod._token_query_suffix(req) == ""

    def test_token_not_turned_into_fingerprint_arg(self):
        """`token` must be consumed by auth, never mapped to --fingerprint-token."""
        result = _mod.parse_connection_params("fingerprint=1&token=s3cr3t")
        assert result["extra_args"] == []


# ---------------------------------------------------------------------------
# Checksum verification fails closed
# ---------------------------------------------------------------------------


class TestChecksumFailClosed:
    def test_raises_when_checksums_unavailable(self, tmp_path):
        f = tmp_path / "archive"
        f.write_bytes(b"unverified")
        with patch("cloakbrowser.download._fetch_checksums", return_value=None):
            with pytest.raises(RuntimeError, match="cannot be integrity-verified"):
                download._verify_download_checksum(f)

    def test_raises_when_no_entry_for_platform(self, tmp_path):
        f = tmp_path / "archive"
        f.write_bytes(b"unverified")
        with patch("cloakbrowser.download._fetch_checksums",
                   return_value={"some-other-file.tar.gz": "00" * 32}):
            with pytest.raises(RuntimeError, match="no entry for"):
                download._verify_download_checksum(f)

    def test_passes_when_entry_matches(self, tmp_path):
        import hashlib
        content = b"the real binary bytes"
        f = tmp_path / "archive"
        f.write_bytes(content)
        digest = hashlib.sha256(content).hexdigest()
        with patch("cloakbrowser.download._fetch_checksums",
                   return_value={get_archive_name(): digest}):
            # Should not raise
            download._verify_download_checksum(f)


class TestFetchChecksumsSkipsJunk:
    def test_html_body_is_skipped_in_favor_of_valid_mirror(self):
        valid = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  file.tar.gz\n"

        def mock_get(url, **kwargs):
            resp = MagicMock()
            resp.raise_for_status = MagicMock()
            if "cloakbrowser.dev" in url:
                resp.text = "<html><body>404 Not Found</body></html>"
            else:
                resp.text = valid
            return resp

        with patch.dict("os.environ", {"CLOAKBROWSER_DOWNLOAD_URL": ""}):
            with patch("cloakbrowser.download.httpx.get", side_effect=mock_get):
                result = download._fetch_checksums()
        assert result == {"file.tar.gz": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}

    def test_parse_rejects_non_hex_lines(self):
        text = "notahash  evil.tar.gz\nGGGG  also-bad.tar.gz\n"
        assert download._parse_checksums(text) == {}


# ---------------------------------------------------------------------------
# Version-tag validation
# ---------------------------------------------------------------------------


class TestVersionTagValidation:
    @pytest.mark.parametrize("v", ["146.0.7680.177.5", "145.0.0.0", "1", "1.2.3.4.5"])
    def test_valid_versions(self, v):
        assert is_safe_version_tag(v)

    @pytest.mark.parametrize("v", [
        "", "../../etc", "146.0; calc", "146'+x", "v1.2.3", "1.2.3-beta", "1.2/3",
    ])
    def test_invalid_versions(self, v):
        assert not is_safe_version_tag(v)

    def test_get_latest_skips_unsafe_tag(self):
        platform_tarball = get_archive_name()
        releases = [
            {"tag_name": "chromium-v9'; evil", "draft": False,
             "assets": [{"name": platform_tarball}]},
        ]
        resp = MagicMock()
        resp.json.return_value = releases
        resp.raise_for_status = MagicMock()
        with patch("cloakbrowser.download.httpx.get", return_value=resp):
            assert download._get_latest_chromium_version() is None
