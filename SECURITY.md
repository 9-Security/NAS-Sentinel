# Security Policy

NAS Sentinel is a security tool: it holds SSH access to a Synology NAS and an
API token for its local dashboard. We take vulnerabilities in it seriously and
appreciate coordinated disclosure.

- [Supported versions](#supported-versions)
- [Reporting a vulnerability](#reporting-a-vulnerability)
- [What happens after you report](#what-happens-after-you-report)
- [Scope](#scope)
- [Security model](#security-model)
- [Known limitations](#known-limitations)
- [Hardening checklist for users](#hardening-checklist-for-users)

---

## Supported versions

Security fixes land on `main` first and ship in the next release. While the
project is in `0.x`, only the latest release receives fixes; there are no
backports to older `0.x` releases.

| Version | Supported |
| --- | --- |
| Latest `0.1.x` release | ✅ |
| `main` (latest commit) | ✅ |
| Older releases, commits and forks | ❌ — please update to the latest release or `main` first |

Your version is shown next to the logo in the dashboard, in the server's
startup banner, and as `version` in `GET /api/status`.

---

## Reporting a vulnerability

**Please do not report security vulnerabilities through public GitHub issues,
pull requests, or discussions.**

**Preferred:** report privately through GitHub:
**[Report a vulnerability](https://github.com/9-Security/NAS-Sentinel/security/advisories/new)**
(repository **Security** tab → **Report a vulnerability**). This keeps the
report, discussion and fix in one private advisory.

**Alternative:** email **[shar@nine-security.com](mailto:shar@nine-security.com)**
with the subject `[NAS-Sentinel security]`. Email is not end-to-end encrypted:
send a short description first, and we will move the details to a private
GitHub advisory with you.

If neither option works for you, open a public issue titled
`Security contact request` containing **no technical details**, and a
maintainer will arrange a private channel.

### What to include

- Affected component (e.g. `server.py` HTTP API, `http_guard.py`, dashboard
  `static/app.js`, `collector_remote.py`, `inotify_stream_remote.py`, Windows
  launcher scripts, Docker image) and the commit SHA you tested.
- Deployment mode: Windows launcher, `start-nas-sentinel.sh`, or Docker Compose;
  bind address (`MONITOR_HOST`) and any `MONITOR_ALLOWED_HOSTS` value.
- Step-by-step reproduction, a minimal proof of concept, and the impact you
  observed (e.g. token disclosure, command execution on the PC or NAS,
  detection bypass).
- Browser and OS versions if the issue involves the dashboard.
- DSM version and model if the issue involves the NAS-side scripts.

### Protect your own data in the report

Redact before sending: your real API token, SSH private keys or passphrases,
`data/config.json`, `data/api_token.txt`, Cloudflare API tokens, public IP
addresses, NAS hostnames, and usernames. Placeholder values are enough for us
to reproduce.

---

## What happens after you report

These are best-effort targets for a small maintainer team, not contractual
guarantees.

| Stage | Target |
| --- | --- |
| Acknowledge receipt | within 3 business days |
| Initial assessment and severity (CVSS v3.1 / v4.0) | within 10 business days |
| Fix for Critical / High | within 30 days of confirmation |
| Fix for Medium / Low | next scheduled update, normally within 90 days |
| Public disclosure | coordinated with you, by default 90 days after the report or when a fix ships, whichever is first |

We will keep you informed of progress, may ask for more detail, and will
tell you if we conclude the report is not a vulnerability and why. When a fix
ships we publish a GitHub Security Advisory (requesting a CVE where
appropriate) and an entry in [`CHANGELOG.md`](CHANGELOG.md). Reporters are
credited by name or handle unless they ask to remain anonymous.

### Good-faith research

We will not pursue or support action against researchers who, in good faith:
test only against systems they own or are authorized to test; avoid privacy
violations, data destruction and service degradation; do not access other
people's NAS devices or data; and give us reasonable time to fix an issue
before disclosing it. This statement covers this project only; it cannot
authorize testing of Synology DSM, Cloudflare, or any third-party service.

---

## Scope

### In scope

| Area | Examples |
| --- | --- |
| Local web server and API (`server.py`, `http_guard.py`) | Authentication bypass, API token disclosure, DNS-rebinding or cross-origin bypass, path traversal in static file serving, request-guard bypass |
| Dashboard (`static/`) | XSS (stored, reflected or DOM), CSP bypass, clickjacking, token theft from `localStorage` |
| SSH handling | Command or argument injection into `ssh` / `ssh-keygen`, host-key pinning bypass, key path validation bypass, weak key or passphrase handling |
| NAS-side scripts (`collector_remote.py`, `inotify_stream_remote.py`) | Code execution or privilege escalation on the NAS, writes to NAS storage, crafted filenames or file contents that break parsing or hide events |
| Detection logic | Reliable, generic bypasses of FIM, webshell, rootkit-indicator or port-baseline checks *that the documentation claims to cover* |
| Secrets at rest | `config.json`, `api_token.txt`, `ssh_known_hosts` or Cloudflare tokens written with weak permissions or leaked into logs or API responses |
| Supply chain | Integrity of the portable-Python download (`scripts/ensure-portable-python.ps1`), Docker image defaults, CI workflow (`.github/workflows/`) |

### Out of scope

- **Unsupported exposure:** running with `MONITOR_HOST=0.0.0.0`, publishing the
  port to a LAN or the internet, or placing it behind a reverse proxy without
  TLS and access control. The documentation marks this as unsupported. Bugs
  that remain exploitable in the default loopback deployment are in scope.
- **Attacker already in control:** an attacker who already has code execution
  as your user on the monitoring PC, or root on the NAS. See
  [Known limitations](#known-limitations).
- **Third-party products:** vulnerabilities in Synology DSM, OpenSSH,
  Python, browsers, or Cloudflare. Report those to the respective vendor.
- Denial of service by a local user against their own dashboard, or volumetric
  attacks.
- Reports produced only by automated scanners, missing best-practice headers
  that do not lead to an exploit, or self-XSS requiring the victim to paste
  code into the console.
- Social engineering, phishing, or physical attacks.

---

## Security model

NAS Sentinel has three trust zones:

```
 Browser (dashboard)  ──HTTP, loopback──▶  Local server (your PC)  ──SSH──▶  Synology NAS
   localStorage token                       data/ secrets, ssh_known_hosts      collector / inotify
                                                                                streamed via stdin
```

### Local server and API

- Listens on `127.0.0.1:8088` by default. Docker Compose publishes
  `127.0.0.1:8088` only; inside the container the server binds all container
  interfaces so the port mapping works.
- Every `/api/*` route requires `Authorization: Bearer <API_TOKEN>`
  (header-based, so a cross-site form or image cannot carry it). Exceptions:
  `/api/auth/status`, and `/api/auth/local-token`, which reveals the token only
  to TCP loopback peers and never trusts `X-Forwarded-For` / `X-Real-IP`.
- Before routing, every request must pass `http_guard.py`:
  the `Host` header must be an IP literal, `localhost`, or a name listed in
  `MONITOR_ALLOWED_HOSTS` (DNS-rebinding defence); a present `Origin` must match
  `Host`; and browser `Sec-Fetch-Site` values other than `same-origin` / `none`
  are refused on `/api/*`.
- Every response carries a Content-Security-Policy with
  `script-src 'self'`, `script-src-attr 'none'`, `connect-src 'self'`,
  `frame-ancestors 'none'`, `base-uri 'none'` and `object-src 'none'`, plus
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, COOP, CORP and
  `Permissions-Policy`. The dashboard has no inline scripts or inline event
  handlers; UI events go through an allowlisted `data-action` registry.

### Secrets on the monitoring PC

- `data/config.json` and `data/api_token.txt` are written with mode `0600` on
  POSIX systems. On Windows, `chmod` cannot restrict readers, so these files
  inherit the ACLs of the folder NAS Sentinel was extracted to; keep it inside
  your user profile. Live configs,
  tokens, `ssh_known_hosts` and machine-specific baselines are gitignored.
- The API token is auto-generated with `secrets.token_urlsafe(32)` if
  `API_TOKEN` is not set.
- Cloudflare API tokens are never returned by the API (masked or
  presence-only).

### SSH

- Uses the system OpenSSH client with `BatchMode=yes`. Key paths must resolve
  inside `~/.ssh`. Keys generated by the setup wizard require a passphrase of
  at least 8 characters.
- The NAS host-key fingerprint is captured during setup; afterwards
  connections use a project-local `known_hosts` with
  `StrictHostKeyChecking=yes`, so a changed host key fails closed.

### NAS side

- No package or agent is installed on the NAS and no files are written to NAS
  storage. The collector and inotify scripts are streamed over SSH to the NAS's
  bundled `python3` via stdin and only read system state.
- They run as the SSH user you configure (a member of `administrators`), not as
  root, and do not invoke `sudo`.

### Outbound network connections

| Destination | When | Notes |
| --- | --- | --- |
| Your NAS (SSH and HTTP/HTTPS ports 80/443/5000/5001) | While monitoring | HTTPS probes deliberately skip certificate verification because DSM commonly uses self-signed certificates; the certificate fingerprint is recorded and compared to a baseline instead |
| `api.cloudflare.com` | Only if the optional Cloudflare integration is enabled | Standard TLS verification |
| `www.python.org` | Windows launcher, first run only, if no Python is found | Official embeddable ZIP, SHA-256 pinned in the repository; mismatches fail closed |
| `fonts.googleapis.com`, `fonts.gstatic.com` | Each time the dashboard loads, from your browser | Web fonts; reveals your IP address and user agent to Google |

No scan results or telemetry are sent anywhere else.

---

## Known limitations

These are inherent to the design or not yet addressed. They are documented so
you can judge the results correctly; reports that only restate them are out of
scope, but ideas for mitigating them are welcome as regular issues.

1. **A compromised NAS can lie.** Monitoring is agentless and relies on the
   NAS's own `python3`, `/proc`, and system binaries. An attacker with root on
   the NAS can tamper with these and falsify telemetry. Treat NAS Sentinel as
   an early-warning and integrity-indicator tool, not as proof that a NAS is
   clean. For incident response, collect evidence from trusted, offline media.
2. **Non-root visibility gaps.** Because collection runs as a non-root
   administrator, checks that need root (for example reading other users'
   `/proc/<pid>/environ`, or some protected files and directories) can be
   silently partial when DSM denies access.
3. **Rootkit checks are indicators.** The rootkit and trojan checks (binary
   hash baseline, `LD_PRELOAD`, hidden-process cross-check, promiscuous
   interfaces, kernel-module allowlist, ELF files in temporary directories)
   are heuristics inspired by `chkrootkit` and `rkhunter`. They can be evaded
   by kernel-level rootkits and can produce false positives after DSM updates.
4. **Token in browser storage.** The dashboard stores the API token in
   `localStorage`. Script injection into the dashboard origin would expose it;
   the strict CSP above is the primary mitigation.
5. **Plain HTTP on loopback.** The dashboard uses HTTP because it is bound to
   loopback. Do not expose it on a network without your own TLS-terminating
   reverse proxy and access control (unsupported; see Scope).
6. **Inline styles.** The CSP still allows `style-src 'unsafe-inline'` because
   the UI uses inline `style` attributes. This does not permit script
   execution.
7. **Third-party fonts.** The dashboard loads fonts from Google (see the table
   above) until they are bundled locally.

---

## Hardening checklist for users

- Keep the default `MONITOR_HOST=127.0.0.1` (and the Compose
  `127.0.0.1:8088:8088` publish rule). Do not publish the dashboard to your LAN
  or the internet.
- Use a **dedicated** SSH key for NAS Sentinel (the wizard's
  `~/.ssh/nas_sentinel_ed25519`) with a strong passphrase. With Docker, mount
  only that one key read-only, never your whole `~/.ssh`.
- Prefer a dedicated DSM administrator account for monitoring, and disable DSM
  SSH when you are not monitoring if that fits your workflow.
- If the dashboard reports an SSH host-key change you did not expect, stop and
  investigate before re-pinning: it can indicate a man-in-the-middle.
- Set `MONITOR_ALLOWED_HOSTS` only if you deliberately reach the dashboard by a
  hostname, and list only names you control.
- Rotate the API token if it may have been exposed: either set a new
  `API_TOKEN` environment variable, or stop the server, remove the `api_token`
  value from `data/config.json` **and** delete `data/api_token.txt`, then
  restart to generate a new one. (Deleting only `api_token.txt` is not enough:
  the token is also stored in `config.json`.)
- Keep NAS Sentinel updated to the latest `main` until tagged releases exist.
