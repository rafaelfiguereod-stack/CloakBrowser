# CloakBrowser — Security Audit & Remediation

**Target:** `CloakHQ/CloakBrowser` (cloned from `https://github.com/CloakHQ/CloakBrowser.git`, commit `dcf9ba5`)
**Component:** Stealth Chromium / drop-in Playwright + Puppeteer replacement (Python package `cloakbrowser` 0.3.31 + parallel TypeScript package) with a `cloakserve` CDP multiplexer, binary download/cache layer, GeoIP/proxy helpers, Widevine seeding, Docker image, and an AWS Lambda integration.
**Scope:** Full source review (Python `cloakbrowser/`, `bin/`; TypeScript `js/src/`; `Dockerfile`, `bin/docker-entrypoint.sh`, Lambda handler; `.github/` CI; `flake.nix`). Install, run, and test on Windows 11 / Python 3.11 / Node 24.
**Method:** Manual review + 3 parallel sub‑agents (JS implementation, CI/supply‑chain, behavioral `human/*` modules). Empirical verification of the live release server (`SHA256SUMS`, attestations) and a real stealth‑browser launch.

> **TL;DR.** This is a mature, security‑conscious codebase that has already had external security review (cloakserve path‑traversal and WebSocket‑Origin bypass were previously reported and fixed; PyPI/npm publish via OIDC; every GitHub Action pinned to a commit SHA; Sigstore attestations; the Lambda handler has real SSRF defenses). **No Critical or unfixed High issues were found.** Five hardening fixes (4 Medium‑class + 1 defense‑in‑depth feature) were applied to the application source and verified. CI/Docker‑level recommendations are listed but **not** auto‑applied (infra/CI changes require maintainer approval).

---

## 0. What was run

| Step | Result |
|------|--------|
| `pip install -e ".[serve,geoip,dev]"` | OK — `cloakbrowser 0.3.31` + deps |
| `cloakbrowser info` / `install` | OK — downloaded `chrome.exe` 146.0.7680.177.5 |
| Real stealth launch (headless → example.com) | OK — title rendered, `navigator.webdriver === false`, realistic UA |
| `pytest -m "not slow"` (baseline) | **499 passed**, 11 failed (pre‑existing Windows‑only), 1 skipped, 36 slow deselected |
| `pytest -m "not slow"` (after fixes) | **533 passed** (+34 new), **same 11** pre‑existing Windows failures → **0 regressions** |
| `tsc --noEmit` (JS) | clean |
| `vitest run` (update/config/proxy/geoip) | 5 pre‑existing Windows‑only failures, **0 regressions** |
| cloakserve auth live probe | `401` (no/wrong token), `200` (Bearer & `?token=`), `200` (default, no token) |

The 11/5 pre‑existing test failures are **environmental** (the suite hard‑codes Linux `.tar.gz` archive names, forward‑slash paths, and POSIX `os.access(X_OK)` semantics; one geoip timing test). They fail identically on the pristine tree on a Windows host and are unrelated to these changes.

---

## 1. Findings & status

| # | Severity | Component | Finding | Status |
|---|----------|-----------|---------|--------|
| **M‑1** | Medium | `bin/cloakserve` | `GET /` status endpoint returned each active session's `proxy` string **including inline `user:pass` credentials** to any client that can reach the port (and to logs). | **Fixed** |
| **M‑2** | Medium | `download.py`, `js/src/download.ts` | Binary checksum verification **failed open**: a missing/absent `SHA256SUMS` (or no entry for the platform archive) only logged a warning and ran the **unverified** binary. | **Fixed (fail‑closed)** |
| **M‑3** | Medium | `js/src/download.ts`, `js/src/config.ts` | The Chromium version, taken from the GitHub release **tag name**, was used **unvalidated** in a Windows PowerShell `-Command` string (zip extraction) and in cache paths → command/path injection if a hostile tag is ever served. | **Fixed** |
| **M‑4** | Low–Med | `js/src/download.ts` | Tar‑extraction guard was weaker than the Python side (substring `..` check only; no resolve‑within‑dest, no symlink/hardlink **target** check) — relied on `node-tar` internals. | **Fixed (parity)** |
| **H‑exposed** | High *if misconfigured* | `bin/cloakserve` | CDP grants full browser control (JS exec, file read, navigation). The server is **localhost‑only by default and documented**, but had **no built‑in authentication** for operators who expose the port. | **Mitigated** — added opt‑in `CLOAKSERVE_AUTH_TOKEN` |
| L‑1 | Low | `geoip.py`/`geoip.ts` | GeoIP `.mmdb` fetched from a **third‑party** GitHub mirror (`P3TERX`) with no integrity check; JS path also lacks a download timeout. | Reported (see §4) |
| L‑2 | Low | `config.py`/`config.ts`, `download.*` | `CLOAKBROWSER_DOWNLOAD_URL` accepts plaintext `http://` (operator‑set MITM enabler; partially neutralized by M‑2 fail‑closed). | Reported |
| L‑3 | Low | `Dockerfile` | Image runs as **root** and launches Chromium with `--no-sandbox` → a renderer exploit on a scraped page = root in container. Intentional/documented tradeoff for the scraping use case. | Reported (CI/infra gate) |
| L‑4 | Low | Lambda `lambda_handler.py` | SSRF guard resolves+blocks private IPs and re‑validates after navigation, but a DNS‑rebinding TOCTOU window remains between validation and Chrome's own fetch. Reasonable mitigation already present. | Reported |
| I‑1 | Info | `human/__init__.py`, `js/src/human/index.ts` | CDP isolated‑world option key is misspelled `grantUniveralAccess` (→ silently ignored). Functional/stealth bug, **not** a vulnerability; it actually keeps the world *without* universal access. | Reported |

**Verified CLEAN** (high‑signal coverage): no `eval`/`exec`/`Function()`/`pickle`/`yaml.load`; no `shell:true`/`os.system`; humanize JS‑evaluation sites pass page data as **bound arguments** (no page→eval injection) and escape operator selectors with `json.dumps`/`JSON.stringify`; no ReDoS in the behavioral modules; SOCKS/HTTP proxy credentials are re‑encoded for Chromium's parser and passed via argv (no shell); the cloakserve WebSocket Origin guard correctly defeats browser CSRF/DNS‑rebinding; `_safe_rmtree` and seed validation block path traversal; PyPI/npm publish via OIDC; Actions pinned to SHAs; `flake.nix` fetches the binary with a pinned hash; npm `package-lock.json` fully integrity‑pinned.

---

## 2. Fixes applied (application source only)

All changes are additive/backward‑compatible and covered by `tests/test_security_audit_fixes.py` (34 new tests, all passing).

### M‑1 — Proxy credential disclosure (`bin/cloakserve`)
- Added `_redact_proxy()` which masks inline `user:pass` → `***` in any proxy URL (HTTP/HTTPS/SOCKS, scheme‑less, IPv6).
- Applied it in `handle_root` (the `/` status JSON) and in the "seed already running" warning log, so credentials never appear in the status response or logs.

### M‑2 — Checksum verification fails closed (`download.py` + `js/src/download.ts`)
- `_verify_download_checksum` / `verifyDownloadChecksum` now **raise** when `SHA256SUMS` cannot be fetched, or contains no entry for this platform's archive, instead of warning and proceeding. The existing `CLOAKBROWSER_SKIP_CHECKSUM=true` escape hatch is preserved for custom mirrors / offline builds.
- `_fetch_checksums` / `fetchChecksums` now **skip empty parses** (e.g. an HTML error page or a redirect to a 404) and fall through to the next mirror, so a misbehaving primary can't shadow a good fallback or satisfy the check with junk.
- `_parse_checksums` (Python) now requires a valid **64‑hex** digest per line (the JS regex already did).
- Verified live: the official release publishes `SHA256SUMS` with this platform's entry, so fail‑closed does **not** break legitimate installs.

### M‑3 — Version‑tag validation (`config.py`/`config.ts` + `download.*`)
- Added `is_safe_version_tag()` / `isSafeVersionTag()` (`^\d+(\.\d+){0,9}$`).
- `_get_latest_chromium_version` / `getLatestChromiumVersion` skip any release whose version isn't a plain dotted‑numeric string; cache‑marker versions are validated before use in `get_effective_version`.
- **JS zip extraction** no longer interpolates paths into the PowerShell `-Command` string — the archive and destination paths are passed via **environment variables** (`$env:...`, plain data) so a path/version containing a single quote or other metacharacter cannot execute as code.

### M‑4 — Tar extraction guard parity (`js/src/download.ts`)
- The `extractTar` filter now resolves each entry against the destination and rejects anything that escapes it, and for symlink/hardlink entries rejects absolute or `..`‑containing **link targets** — matching the Python implementation instead of relying solely on `node-tar`.

### H‑exposed — Opt‑in authentication for cloakserve (`bin/cloakserve`)
- New `CLOAKSERVE_AUTH_TOKEN` env var. **Unset → behavior is identical to before** (localhost‑only, no auth). When set, an aiohttp middleware requires the token on **every** HTTP and WebSocket request via `Authorization: Bearer <token>`, `X-Cloak-Token`, or `?token=<token>`, compared in constant time (`hmac.compare_digest`).
- A query‑string token is propagated into the rewritten `webSocketDebuggerUrl`, so the end‑to‑end `connect_over_cdp("http://host:9222?token=…")` flow keeps working. `token` is added to `SPECIAL_PARAMS` so it is never turned into a `--fingerprint-token` Chrome arg. Startup logs whether auth is enabled.
- Live‑verified: `401` without/with a wrong token, `200` with a correct token, `200` by default.

---

## 3. Files changed

```
 bin/cloakserve              | +redaction, +CLOAKSERVE_AUTH_TOKEN middleware, +token URL propagation
 cloakbrowser/config.py      | +is_safe_version_tag, marker-version validation
 cloakbrowser/download.py    | checksum fail-closed, mirror-shadow fix, 64-hex parse, version guard
 js/src/config.ts            | +isSafeVersionTag, marker-version validation
 js/src/download.ts          | checksum fail-closed, version guard, env-var PowerShell, tar guard parity
 tests/test_security_audit_fixes.py | +34 regression tests (new)
```

No dependency, schema, CI, Dockerfile, or `.env` changes were made (those are change‑gated).

---

## 4. Recommendations NOT auto‑applied (require maintainer approval — CI/infra/Docker)

1. **Publish `SHA256SUMS` from CI.** Today no committed workflow generates it (the maintainer uploads it manually; it *is* present on every release, which is why M‑2 fail‑closed is safe). Add a release step: `sha256sum cloakbrowser-* > SHA256SUMS && gh release upload "$TAG" SHA256SUMS --clobber`, and ideally build the archives in CI so the existing Sigstore attestation covers CI‑built bytes.
2. **GeoIP DB integrity (L‑1).** Publish and verify a checksum for `GeoLite2-City.mmdb`, prefer an owned/official mirror over `P3TERX`, and add a download timeout on the JS path (the Python path already has 300 s). *(A JS timeout patch was prepared but reverted — it conflicts with an explicit maintainer test asserting the DB‑download fetch options; pair the timeout with that test update.)*
3. **Enforce HTTPS on `CLOAKBROWSER_DOWNLOAD_URL` (L‑2)** (or warn loudly on `http://`).
4. **Dockerfile (L‑3):** add a non‑root `USER`, and document the `--no-sandbox` requirement / recommend `--security-opt seccomp` + dropped capabilities.
5. **CI hygiene:** add a `docker` ecosystem to `dependabot.yml`; set `permissions: { contents: read }` at the top of `ci.yml`; downgrade `attest-release.yml` to `contents: read`; use `npm ci` (not `npm install`) in CI/Docker to honor the pinned lockfile.
6. **Fix the `grantUniveralAccess` typo (I‑1)** only if universal‑access is actually intended (then re‑review the isolated‑world trust boundary).

---

## 5. Disposition

- Working tree contains the 5 source fixes + new test file; **not committed**, **not pushed**, no disclosure performed (pending maintainer's preference). `main` is untouched.
- Suggested next step: commit to a `security-audit-fixes` branch; open the CI/Docker items above as issues/PRs for maintainer review.
