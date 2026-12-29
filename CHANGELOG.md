# Changelog

All notable changes to [NAS-Sentinel](https://github.com/9-Security/NAS-Sentinel) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- **Remote inotify stream lingered on the NAS after the SSH session ended ([#17](https://github.com/9-Security/NAS-Sentinel/issues/17)):** `inotify_stream_remote.py` waited only on the inotify fd, so it noticed a closed SSH channel only when its next heartbeat (every 20 s, checked every 10 s) failed to write; a restarted server could briefly overlap with the old stream. The event loop now uses `select.poll()` and also watches stdout for hang-up (`POLLERR` on a pipe, `POLLHUP` on a socket), closing the inotify fd and exiting 0 right away; a `BrokenPipeError` on write also exits quietly. The 20 s heartbeat stays as a fallback. A network drop with no TCP FIN/RST is still detected only once sshd itself times out the session.

## [0.1.0] - 2026-12-12

First tagged release. Everything below landed on `main` before versioning began.

### Added

- **Release version ([#21](https://github.com/9-Security/NAS-Sentinel/issues/21)):** `__version__` in `nas-sentinel/server.py` is the single source of truth. It is printed in the startup banner, returned as `version` by `GET /api/status`, and shown next to the logo in the dashboard. `tests/test_version.py` fails CI if it is not valid SemVer or does not match the newest release heading in this file.
- **Contributor guide and GitHub templates ([#19](https://github.com/9-Security/NAS-Sentinel/issues/19)):** `CONTRIBUTING.md` / `CONTRIBUTING.zh-TW.md` cover how to report bugs (what to include, which logs, what secrets to strip), development setup, the local test / lint commands and CI matrix, project rules (Python 3.8 for NAS-side scripts, stdlib only, read-only NAS side, security defaults, CSP, three-language i18n, CRLF launchers, no private data, bilingual docs) and the one-issue-per-PR workflow. New bilingual issue forms (`.github/ISSUE_TEMPLATE/bug_report.yml`, `feature_request.yml`) collect version, launch method, OS, Python, DSM and logs; `config.yml` disables blank issues and routes vulnerabilities to private reporting. `.github/pull_request_template.md` mirrors the checks CI and reviewers apply. Both READMEs link the guide.
- **`SECURITY.md`:** private reporting via GitHub Private Vulnerability Reporting (enabled) or `shar@nine-security.com`, best-effort response targets and 90-day coordinated disclosure, in/out-of-scope table, security model (trust zones, API auth, request guard, CSP, secrets at rest, SSH host-key pinning, NAS-side behaviour), an accurate list of outbound connections, known limitations (agentless trust in the NAS userland, non-root visibility gaps, rootkit checks as indicators), and a user hardening checklist. Linked from both READMEs, whose privacy section now lists the optional outbound connections instead of implying there are none.
- **Continuous integration** (`.github/workflows/ci.yml`): ruff (correctness rules, `py38` target via `ruff.toml`), ShellCheck, PowerShell syntax check; test matrix on Python 3.8 (DSM 7.x bundled Python) / 3.10 / 3.12 / 3.13 on Linux plus Windows and macOS; Docker Compose smoke test (`scripts/ci/docker-smoke.sh`) probing reachability, Bearer auth and the DNS-rebinding guard from the host. Least-privilege `contents: read` token, no persisted checkout credentials. Third-party actions are pinned to full commit SHAs (with the version tag as a comment) and `scripts/ci/check-action-pins.sh` fails the Lint job on any unpinned `uses:`; Dependabot bumps the SHAs.
- **Remote-script smoke tests:** `collector_remote.py` is piped to `python - fast` exactly as over SSH and its JSON schema is checked; `inotify_stream_remote.py` must emit `ready` and report an `fs_event` when `~/.ssh/authorized_keys` is created under a temporary `HOME`.

- **P2 portable Windows launcher (first slice):** `start-nas-sentinel.bat` prefers `runtime\python\` embeddable CPython, then PATH / AppData installs; if none exist it runs `scripts/ensure-portable-python.ps1` to download the official python.org Windows embed zip (no installer, PATH unchanged). VBS resolves the same portable runtime. Docs: `scripts/PORTABLE-WINDOWS.md`, README / README.zh-TW “double-click this” path. Signed single-file `.exe` / macOS app / Authenticode deferred (AV / signing caveats). Security model unchanged (loopback bind, Bearer, loopback-only local-token).
- **P1 guided SSH setup:** Setup wizard shows always-visible DSM step cards (enable SSH → administrators group → generate key + copy-to-clipboard authorize command) with novice-first zh-TW / EN / JP copy. SSH probe failures map coarse `error_code` values to actionable “what to do next” recovery UI (retry / jump to steps / copy authorize command). `/api/setup/save` returns `error_code` when go-live probe fails. README / README.zh-TW match the guided flow; terminal/file digs remain backup paths. Security model unchanged (Bearer on `/api/*`, loopback-only local-token, no `0.0.0.0` defaults).
- **P0 novice unlock:** `GET /api/auth/local-token` returns the API token only to TCP loopback peers (`127.0.0.1` / `::1`; never trusts `X-Forwarded-For`). The browser auto-stores it on first visit so users need not dig `data/api_token.txt`. Auth gate adds Localhost unlock / Copy token; Bearer auth remains required for all other `/api/*`. Start scripts and README / README.zh-TW describe auto-unlock as primary and the token file as backup.

### Fixed

- **Dashboard header clipped the threat badge on narrow windows ([#23](https://github.com/9-Security/NAS-Sentinel/issues/23)):** the action buttons never shrank or wrapped and the brand area hid its overflow, so below about 1150px the threat badge was cut off, below about 800px it disappeared, and phones scrolled sideways. The header now wraps: the action cluster moves to its own row (and wraps its buttons on phones), the brand title and badge wrap instead of clipping, and the long host / status line no longer decides the header width. Wide layouts are unchanged.
- **Windows: stopping the server left orphan processes on the PC and the NAS ([#14](https://github.com/9-Security/NAS-Sentinel/issues/14)):** `stop-nas-sentinel.bat` killed only the listening `pythonw.exe` (no `/t`), so the `ssh.exe` streaming inotify events survived, kept its SSH session, and left `python3 -u -` running on the NAS; restarts accumulated them. The stop script now uses `taskkill /f /t`, and the server (new `nas-sentinel/process_guard.py`) places itself in a Windows Job Object with `KILL_ON_JOB_CLOSE`, so children also die when the server is ended from Task Manager or crashes. On all platforms the inotify `ssh` child is tracked and terminated on graceful shutdown, and SIGTERM now shuts down cleanly (exit 0; also helps `docker stop`).
- **Windows: auto-start failed silently when Python was not in the per-user AppData folder ([#15](https://github.com/9-Security/NAS-Sentinel/issues/15)):** Task Scheduler runs `start-nas-sentinel-background.vbs` in its own environment, so the interpreter the `.bat` resolved never reached it, and the VBS did not search PATH or all-users installs. The VBS now reads the interpreter the `.bat` recorded (`nas-sentinel/data/launcher_python.txt`, written by Python as UTF-16LE so non-ASCII profile paths such as `C:\Users\王小明` survive; BOM/CRLF/ANSI hint files are also accepted), searches PATH (rejecting `WindowsApps` stubs), per-user and all-users installs for Python 3.8 – 3.20 (incl. `-32`), and `pyw.exe`, and logs every launch or failure to `nas-sentinel/data/launcher.log`. `start-nas-sentinel.bat` searches the same locations, detects an already-running server, and prints `[OK]` / opens the browser only after the port is listening; otherwise it shows the log tail and how to see the error. Paths containing parentheses (e.g. `Program Files (x86)`) no longer break the batch blocks. `NAS_SENTINEL_UNATTENDED=1` skips browser and `pause`; `MONITOR_PORT` is honoured by start and stop scripts. `.gitattributes` forces CRLF for `.bat` files.
- **Docker deployment was unreachable from the host:** the image and compose file set `MONITOR_HOST=127.0.0.1` *inside* the container, but Docker port publishing forwards to the container's eth0, so `127.0.0.1:8088` on the host reset every connection. The container now listens on all container interfaces (`MONITOR_HOST=0.0.0.0`); host exposure is still limited by the `127.0.0.1:8088:8088` publish rule. Also set `PYTHONUNBUFFERED=1` so `docker logs` shows the startup banner, show a container-specific banner instead of the all-interfaces warning, and drop the obsolete compose `version` key.
- `start-nas-sentinel.sh` is now committed with the executable bit, so `./start-nas-sentinel.sh` works after `git clone`.

- **P2 launcher review (#10):** pin SHA-256 for `python-3.12.10-embed-{amd64,arm64,win32}.zip` and fail closed on mismatch; constrain `-Version` to `x.y.z` with in-repo pins only; path-contained zip extract; reject Windows Store `WindowsApps` python stubs so PATH aliases no longer skip portable fetch.
- EN/JP leftover audit after #6: `t()` no longer falls back to Traditional Chinese under EN/JP (fail closed); after dashboard render only id-less chrome `data-i18n` is refreshed (never clobber live KPI/badge/banner fields); server-fed labels (FIM targets, services, endpoints, rootkit/posture checks, CF probe classes, anomaly/inotify phrases) localized via stable-id maps; theme toggle titles de-bilingualized; duplicate `setup.keygen_link` removed.
- EN / JP UI localization: expanded `I18N` tables (~287 keys), wired previously Chinese-only dashboard / setup / admin / Cloudflare strings via `data-i18n`, and localized JS toasts/errors (including #5 skip / save / go-live). Moved `/app.js` to end of `index.html` so initial language apply covers setup modals. Language-menu labels use native names only (`繁體中文`, `日本語`, `English`) — no bilingual `TW […]` / `EN […]` style.
- Setup wizard no longer dead-ends without a reachable NAS: added **Skip / offline SOC** (`POST /api/setup/skip-offline` + UI button) that sets `is_configured=true` with `offline_mode=true`, dismisses the modal, and pauses SSH poller/inotify until a real Save & Launch succeeds.
- Offline skip **no longer rewrites** `nas_host` / `nas_user` / `nas_port` / `ssh_key_path` (flags only). Removed dangerous SSH/`probe` fallback to `127.0.0.1` when host is blank. Reject saving `nas_host` of `127.0.0.1`/`localhost` (that is `web_host` only).
- `/api/setup/save` **always persists** connection settings; SSH probe only gates going live. UI splits **儲存連線設定** (draft) vs **測試並上線** (save + probe; on timeout still keeps the saved host/key and stays offline). Blank key field keeps the existing key.

### Security

- **DNS rebinding / cross-origin guard:** the loopback check on `GET /api/auth/local-token` trusted the TCP peer only, so a malicious web page that rebinds its own hostname to `127.0.0.1` could read the API token from the user's browser and then call every `/api/*` route. New `nas-sentinel/http_guard.py` runs before routing on every `GET` / `HEAD` / `POST`: the `Host` header must be an IP literal, `localhost`, or a name listed in `MONITOR_ALLOWED_HOSTS` (or `allowed_hosts` in `config.json`); a present `Origin` must match `Host` exactly (`null` refused); and on `/api/*`, browser `Sec-Fetch-Site` values other than `same-origin` / `none` are refused. Top-level navigation to the dashboard from other sites still works. Refusals return `400`/`403` JSON with an `error_code` and are logged to stderr as `[http-guard]`.
- **Security response headers** on every response (static, JSON, errors): `Content-Security-Policy` (`connect-src 'self'`, `frame-ancestors 'none'`, `base-uri 'none'`, `object-src 'none'`), `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, `Permissions-Policy`.
- **Strict script CSP (XSS mitigation):** removed `'unsafe-inline'` from `script-src` and added `script-src-attr 'none'`. All 60 inline `onclick` / `onchange` / `oninput` handlers (including those in `innerHTML` templates) became `data-action` / `data-change-action` / `data-input-action` attributes dispatched by one delegated listener through a frozen allowlist registry (`UI_ACTIONS` in `app.js`; names are never resolved on `window`). The delegate walks from the event target up to `<body>` and honours `stopPropagation()`, preserving the previous bubbling semantics of menus and modal overlays. The zero-flicker theme bootstrap moved from an inline `<script>` to `static/theme-init.js`, and the `javascript:void(0)` link became `href="#"`. An injected `<img onerror=...>` is now blocked by the browser. `tests/test_frontend_csp.py` fails CI if inline handlers, inline scripts or `javascript:` URLs return, or if markup and registry drift apart.
- Added the first automated tests (`tests/`, stdlib `unittest`): unit tests for the guard plus end-to-end tests against the real request handler on an isolated temp copy of the app. Run: `python3 -m unittest discover -s tests -t .`

Security hardening from the internal code review, shipped across [#1](https://github.com/9-Security/NAS-Sentinel/pull/1) and [#2](https://github.com/9-Security/NAS-Sentinel/pull/2).

#### [#1](https://github.com/9-Security/NAS-Sentinel/pull/1) — API auth, Docker defaults, secrets & trust pinning

- **C1** — Required `Authorization: Bearer <API_TOKEN>` on all `/api/*` routes (deny by default). `/api/auth/status` remains the only public API. Auto-generated tokens are written to `nas-sentinel/data/api_token.txt` when unset.
- **C2** — Bound Docker Compose / Dockerfile defaults to `127.0.0.1` (not `0.0.0.0`); stopped mounting the entire host `~/.ssh`; documented that network exposure without auth is unsupported.
- **H1** — Stripped raw Cloudflare API tokens from API responses; returned masked / presence flags only.
- **H2** — Stopped empty-passphrase `ssh-keygen` (`-N ""`); required a passphrase (min 8) or refused auto-generate with docs for `ssh-agent`.
- **H3** — Allowlisted / validated `ssh_key_path` under `~/.ssh`; hardened setup probe and save endpoints behind auth + path checks.
- **M1** — Pinned SSH host-key fingerprints into a dedicated `data/ssh_known_hosts` and used `StrictHostKeyChecking=yes` after pin.
- **M3** — Applied `chmod 0600` to secret files (`config.json`, Cloudflare config, API token, known_hosts, generated private keys).
- **M4** — Elevated TLS certificate pin mismatches against the HTTP baseline to CRITICAL (fail closed on pin change).
- **M5** — Replaced committed real-host baselines with gitignored live files and tracked `*_baseline.example.json` templates.
- **M6** — Used Authorization-header auth (not cookies) for CSRF-resistant browser API calls.

#### [#2](https://github.com/9-Security/NAS-Sentinel/pull/2) — Remaining M2 / L1 / L3 (stacks on #1)

- **M2** — Returned SSH private-key references to clients only as `~/.ssh/<basename>` (never absolute paths).
- **L1** — Mapped SSH connection / collect failures to coarse `error_code` values; kept raw stderr in server logs only.
- **L3** — Removed hard-coded historical attacker IPs from the default Security tab; optional RFC 5737 demo rows only when `NAS_SENTINEL_DEMO_AUTH_INTEL=1`.

### Changed

- Updated `.env.example`, `README.md`, `README.zh-TW.md`, and start scripts for API token unlock and localhost Docker bind defaults.
- Added an in-browser API token gate that stores the Bearer token in `localStorage` for this origin.

### Notes

Deferred review items (still open): **L2** (collector/inotify JSON schema validation), **L4** (webshell heuristic coverage).

[Unreleased]: https://github.com/9-Security/NAS-Sentinel/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/9-Security/NAS-Sentinel/releases/tag/v0.1.0
