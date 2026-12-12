# NAS Sentinel — Zero-Footprint Real-Time Security & File Integrity Monitoring for Synology DSM

<p align="center">
  <b>English</b> | <a href="README.zh-TW.md">繁體中文</a> | <a href="docs/USER_GUIDE.md">📖 User Guide</a> | <a href="docs/ARCHITECTURE.md">🏗️ Architecture</a> | <a href="CHANGELOG.md">Changelog</a> | <a href="SECURITY.md">🔒 Security</a> | <a href="CONTRIBUTING.md">🤝 Contributing</a>
</p>

<p align="center">
  <a href="https://github.com/9-Security/NAS-Sentinel/actions/workflows/ci.yml"><img src="https://github.com/9-Security/NAS-Sentinel/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.synology.com"><img src="https://img.shields.io/badge/Target-Synology%20DSM%207.x-00e5ff.svg" alt="Target: Synology DSM 7.x"></a>
  <img src="https://img.shields.io/badge/NAS%20Footprint-Zero%20(No%20Packages)-00ff41.svg" alt="Zero Footprint">
  <img src="https://img.shields.io/badge/Architecture-ARM64%20%7C%20x86__64-orange.svg" alt="Architecture">
  <a href="http://127.0.0.1:8088"><img src="https://img.shields.io/badge/UI-Cyber%20SOC%20Dashboard-purple.svg" alt="Cyber SOC Dashboard"></a>
</p>

<p align="center">
  <img src="docs/assets/dashboard-hero.png" alt="NAS Sentinel Cyber SOC dashboard" width="100%">
</p>

**NAS Sentinel** is an open-source, beginner-friendly, **zero-footprint, millisecond-level File Integrity Monitoring (FIM) and Rootkit / Anti-Trojan security watchdog** specifically engineered for **Synology NAS (DSM 7.x)** devices.

Equipped with a built-in **Web Setup Wizard**, it guides beginners through DSM clicks (enable SSH, authorize a key, unlock the passphrase). **Double-click starts the local SOC UI on this PC**; finishing the first secure NAS connection usually takes a short guided session — not a single click to a fully live monitor.

---

## 📋 Step 1: Enable SSH Access on Synology DSM (Prerequisites)

NAS Sentinel performs zero-footprint security telemetry over an encrypted SSH connection. The **Setup Wizard shows these same three steps as on-screen cards** (with a copy-to-clipboard authorize command). You can follow either the wizard or this README.

### 1. Enable DSM SSH Service
1. Log in to your Synology DSM web desktop with an administrator account.
2. Go to **Control Panel ➔ Terminal & SNMP ➔ Terminal**.
3. Check **"Enable SSH service"** (Default Port: `22`) and click **Apply**.

### 2. Ensure User is in `administrators` Group
By default, Synology DSM security policies **only allow users in the `administrators` group to log in via SSH**. Ensure your account belongs to the `administrators` group in **Control Panel ➔ User & Group**.

### 3. Authorize a login key once (choose one)
Background monitoring needs a key-based login (no password prompt each scan). Prefer the wizard:

- **Method A: Setup Wizard + DSM Task Scheduler (recommended for beginners)**:
  1. In the wizard, click **Generate key**, set a protection password (min 8 characters; empty passwords are refused).
  2. Click **Copy**, then in DSM open **Control Panel ➔ Task Scheduler**.
  3. **Create ➔ Scheduled Task ➔ User-defined script** — set the task user to your admin account, paste the copied one-liner, save, and **Run once**.
  4. Unlock the key once on this PC (`ssh-agent`) so background scans can use it, then click **Test connection**.

- **Method B: Computer terminal (PowerShell / macOS) — backup path** (examples use an existing personal key `id_ed25519`; the wizard’s dedicated key is `~/.ssh/nas_sentinel_ed25519`):
  ```bash
  # Windows PowerShell (personal key example — swap for nas_sentinel_ed25519.pub if you used Generate key):
  type $env:USERPROFILE\.ssh\id_ed25519.pub | ssh <USER>@<NAS-IP> "mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 700 ~/.ssh && chmod 600 ~/.ssh/authorized_keys"

  # macOS / Linux:
  ssh-copy-id -i ~/.ssh/id_ed25519.pub <USER>@<NAS-IP>
  ```

> *Note: Synology DSM 7.x firmware includes Python 3 natively. You do NOT need to install anything from Package Center on the NAS!*

---

## ⚡ Step 2: Quickstart — Launch Local SOC UI, Then Connect NAS

### Step 1: Clone or Download
Clone this repository or download and extract the release zip:
```bash
git clone https://github.com/9-Security/NAS-Sentinel.git
cd NAS-Sentinel
```

### Step 2: Start the Local Web Server
*(This launches the local server on your **own computer**—you do NOT need to edit configuration files beforehand; your default browser will open automatically. Connecting the NAS is the guided wizard steps that follow.)*
- **Windows Users (novice path)**: Double-click [`start-nas-sentinel.bat`](start-nas-sentinel.bat).  
  That starts the local UI after extract/clone. It prefers a portable Python under `runtime\python\` (downloads the official embeddable build from python.org on first run if needed — **no “Add Python to PATH” installer**). Runs detached in the background and opens your browser. Details: [`scripts/PORTABLE-WINDOWS.md`](scripts/PORTABLE-WINDOWS.md).
- **macOS / Linux Users**: Run `./start-nas-sentinel.sh` (system `python3` still required on this slice).
- **Docker Users**: Copy `.env.example` → `.env`, set a high-entropy `API_TOKEN`, then run `docker compose up -d`.  
  Compose **publishes `127.0.0.1:8088` only** on the host (inside the container the server listens on all container interfaces so the port mapping works). Open `http://127.0.0.1:8088` and paste your `API_TOKEN` (localhost auto-unlock does not apply through Docker's port mapping). Mount a **single dedicated SSH key** if needed — never the entire `~/.ssh` directory. Publishing the port on all interfaces without auth is **unsupported**.
- **NAS SSH from Windows**: keep **OpenSSH Client** enabled (Optional features) so the wizard can probe your Synology. Portable Python does not replace `ssh` / `ssh-keygen`.

### Step 3: Dashboard unlocks on this PC, then configure NAS
Your browser will open `http://127.0.0.1:8088`.
1. **Localhost unlock (preferred):** visiting from this machine auto-loads the API token into the browser (loopback TCP only — `127.0.0.1` / `::1`). You should **not** need to dig `api_token.txt` on the happy path.
2. **Backup:** the server still prints the token and writes `nas-sentinel/data/api_token.txt` (or set `API_TOKEN` in `.env`) if you must paste manually.
3. **APIs stay Bearer-protected:** every other `/api/*` call still sends `Authorization: Bearer <token>` from localStorage (CSRF-resistant). Remote / non-loopback clients never receive the bootstrap token.
   Requests whose `Host` / `Origin` is not an IP literal or `localhost` are refused (DNS-rebinding guard). If you intentionally reach the UI by hostname, add it to `MONITOR_ALLOWED_HOSTS`.
4. The **Setup Wizard** walks you through DSM steps (enable SSH → admin group → authorize key with copy-to-clipboard), then asks for:
   - **NAS LAN IP**: e.g., `192.168.1.100` (never `127.0.0.1` — that is this PC’s UI).
   - **NAS admin username** (must be in `administrators`).
   - **SSH port** (default `22`; enter yours if customized).
   - **Login key** on this PC under `~/.ssh/` (prefer **Generate key** in the wizard).
5. **Click "Test connection & probe NAS"**: On success, shows DSM/arch and pins the SSH host-key fingerprint. On failure, the UI maps the error to **what to do next** (timeout / refused / unreachable / auth / host-key change).
6. **Click "🛡️ Test & go live"**: Saves to `data/config.json` (mode `0600`), establishes baselines when SSH works, and launches the SOC. You can also **Save connection settings** first and go live later.

> 💡 **Prefer text configuration files? (Optional / advanced)**  
> Copy `.env.example` to `.env` and set `API_TOKEN`, `NAS_HOST`, `NAS_USER`, and `NAS_PORT` prior to Step 2. Digging `api_token.txt` is a **backup** only — localhost auto-unlock is the happy path.

---

## 🚀 Background Daemon & Auto-Start Management

NAS Sentinel runs as an independent daemon decoupled from your terminal or IDE:

### 1. Manual Background Start
**Double-click `start-nas-sentinel.bat`** (novice launcher for the local server). It runs silently in the background:
```bat
start-nas-sentinel.bat
```
- **Dashboard URL**: `http://127.0.0.1:8088`
- First run without system Python fetches portable CPython into `runtime\python\` (or ship that folder in a release zip for offline use).

### 2. Auto-Start on Windows Logon (Recommended)
Register NAS Sentinel as a Windows Scheduled Task that launches silently whenever you log in:
```bat
install-autostart-service.bat
```
- To uninstall auto-start: double-click `uninstall-autostart-service.bat`.

### 3. Stop Service
To cleanly terminate the background server (and its SSH child processes) and release port 8088:
```bat
stop-nas-sentinel.bat
```

### 4. Troubleshooting the Windows launcher
- `start-nas-sentinel.bat` only prints `[OK]` once the server is actually listening; otherwise it shows why.
- Auto-start problems (nothing happens at logon): check `nas-sentinel\data\launcher.log`, then run `start-nas-sentinel.bat` once so the launcher remembers which Python to use. Details: [`scripts/PORTABLE-WINDOWS.md`](scripts/PORTABLE-WINDOWS.md).

---

## 🌟 Key Features

### 1. 🛡️ Zero Footprint on NAS (No Package Installation)
- Synology root partitions `/` are tiny (~2.3 GB). Heavy enterprise SIEM agents (Wazuh, OSquery, Tripwire) quickly exhaust flash storage or RAM on home/entry-level NAS models.
- NAS Sentinel streams execution directly over SSH stdin and outputs to stdout. **Zero files are written to NAS flash storage, and no package managers (ipkg/opkg/gcc/auditd) are required**. Telemetry stays lightweight with low NAS CPU/RAM overhead.

### 2. ⚡ Linux Kernel inotify Millisecond Event Streaming
- Bypasses auditd entirely by calling the Linux kernel's `libc.so.6` `inotify` syscall directly via standard library `ctypes`.
- Real-time event monitoring across hundreds of critical web and system directories (exact watch set is DSM/baseline-dependent), catching file creation, modification, attribute changes, moves, and deletions in sub-second time.

### 3. 🕸️ Web Server & File Integrity Monitoring (FIM)
- Continuously inspects Nginx configurations (`/etc/nginx`), DSM web portals (`/usr/syno/synoman`), user web directories (`/volume1/web`), and core security configurations across thousands of files as reported by your baseline.
- Computes SHA-256 hashes, permission modes, and owners while running a sliding-window Webshell pattern matcher.

### 4. 🕵️ DSM Rootkit & Trojan Detection Engine
- Implements 6 core checks inspired by `chkrootkit` and `rkhunter`:
  - **Critical System Binaries SHA-256 Baseline**: Validates `/bin/ps`, `ls`, `netstat`, `sshd`, `sudo`, `nginx`, and other high-risk binaries, following symlinks to real executable binaries.
  - **`LD_PRELOAD` Hijacking**: Checks `/etc/ld.so.preload` and inspects `/proc/*/environ`.
  - **Hidden / Phantom Processes**: Cross-compares kernel `/proc` PIDs against `ps -eo pid` to identify invisible rootkits.
  - **Promiscuous Network Sniffing**: Inspects `IFF_PROMISC` (`0x100`) flags on all physical network adapters.
  - **Kernel Module (LKM) Whitelisting**: Compares loaded modules in `/proc/modules` against a verified baseline (`lkm_baseline.json`; module count varies by DSM).
  - **Known Rootkit Directories & `/dev/shm`, `/tmp` ELF Scan**: Identifies suspicious ELF executables dropped in temporary locations.

### 5. 🌐 Network Matrix & Port Anomaly Detection
- Categorizes connections into Local, LAN, and WAN in real time.
- Compares active listening ports against baseline; any unauthorized newly opened port immediately triggers high-severity visual alarms.

### 6. 🌐 Cloudflare Edge Threat Intelligence (WAF Probes)
- Designed for NAS setups exposed via Cloudflare Tunnels (Zero Trust). Connects directly to Cloudflare's GraphQL Analytics API (`firewallEventsAdaptive`).
- Pulls edge directory probing logs (`/.env`, `wp-config.php`, `/.git`, bot scanners) directly from Cloudflare Anycast edge nodes without turning on DSM Nginx access logs or wearing down disks.
- Categorizes attack attempts (Sensitive Config Probe, CMS Scanner, Database Admin Probe) and shows TOP 5 targeted paths and origin countries.

### 7. 🎨 Nine-Security Cyber SOC Visual Theme
- Cyberpunk Command Center theme crafted by [Nine-Security](https://nine-security.com): Deep Black grid backdrop (`#050505`), subtle scanlines, Terminal Matrix Green (`#00ff41`), and Cyber Cyan (`#00e5ff`).
- High-DPR smooth responsive charts with 2-second anti-spam cooldown, global state locks, and interactive modals.

---

## 📁 Repository Structure

```
NAS-Sentinel/
├── nas-sentinel/                # [Core Server & Agent Code]
│   ├── server.py                # Local HTTP server, telemetry engine, REST API & scheduler
│   ├── collector_remote.py      # NAS remote read-only FIM, Rootkit & telemetry collector
│   ├── inotify_stream_remote.py # NAS remote Linux kernel inotify streaming engine (ctypes)
│   ├── cloudflare_intel.py      # Cloudflare GraphQL edge threat intelligence client
│   ├── static/                  # Cyber SOC Web Frontend
│   │   ├── index.html           # Dashboard UI & Web Setup Wizard
│   │   ├── app.js               # Frontend controller, polling loop & wizard logic
│   │   ├── logo_v2.png          # Nine-Security brand emblem
│   │   └── favicon.png          # Browser favicon
│   └── data/                    # Storage for baselines & configs (private configs gitignored)
│       ├── config.example.json  # Configuration template
│       ├── fim_baseline.json    # File integrity baseline
│       ├── port_baseline.json   # Listening ports baseline
│       └── lkm_baseline.json    # Kernel modules baseline
│
├── start-nas-sentinel.bat       # Windows silent background launcher ← double-click this
├── stop-nas-sentinel.bat        # Windows stop server script
├── install-autostart-service.bat# Windows register Scheduled Task on logon
├── uninstall-autostart-service.bat # Windows unregister Scheduled Task
├── start-nas-sentinel.sh        # Linux / macOS launcher
├── scripts/                     # Portable Windows helpers (embeddable Python)
│   ├── ensure-portable-python.ps1
│   └── PORTABLE-WINDOWS.md
├── runtime/                     # Optional local portable CPython (gitignored; auto-fetched)
├── tests/                       # unittest suite (guard, end-to-end HTTP, remote-script smoke)
├── .github/workflows/ci.yml     # CI: lint, test matrix (Py 3.8–3.13, Linux/Windows/macOS), Docker smoke
├── Dockerfile                   # Docker container definition
├── docker-compose.yml           # Docker Compose deployment file
├── LICENSE                      # MIT Open-Source License
├── CHANGELOG.md                 # Keep a Changelog release notes
├── CONTRIBUTING.md              # Contributor guide (CONTRIBUTING.zh-TW.md: 繁體中文)
├── SECURITY.md                  # Security policy & private vulnerability reporting
├── README.md                    # Primary English documentation (this file)
└── README.zh-TW.md              # Traditional Chinese documentation (繁體中文說明)
```

---

## 🔒 Privacy & Security First

NAS Sentinel is built with strict privacy-preserving principles. See [`SECURITY.md`](SECURITY.md) for the full security model, known limitations, outbound connections, and how to **report a vulnerability privately**.
- **Localhost-first**: Default bind is `127.0.0.1`. Docker Compose publishes `127.0.0.1:8088` only. **Network exposure without authentication is unsupported.**
- **API authentication**: Every `/api/*` route requires `Authorization: Bearer <API_TOKEN>` (header-based, CSRF-resistant), except `/api/auth/status` and loopback-only `/api/auth/local-token` (TCP peer `127.0.0.1` / `::1` only; never trusts proxy headers). Every request also passes a DNS-rebinding / cross-origin guard (`Host` allowlist, same-origin `Origin`, `Sec-Fetch-Site`), and all responses carry CSP, `X-Frame-Options: DENY` and related security headers. Cloudflare tokens are never returned in API responses (masked/presence only).
- **SSH hardening**: Key paths must stay under `~/.ssh`; auto-generated keys require a passphrase; host-key fingerprints are pinned after first successful setup.
- **Zero Cloud Telemetry**: Scan results and telemetry never leave your local machine. The only other outbound connections are optional or one-time (Cloudflare API if enabled, python.org for the Windows portable runtime, Google Fonts from the browser); see `SECURITY.md`.
- **Git-Safe Credentials**: Live configs, API token file, known_hosts, and machine baselines are gitignored; only `*.example.json` templates are tracked.
- **Read-Only Telemetry**: Remote execution on the NAS is 100% read-only and never makes unauthorized modifications to your DSM system.

---

## 🧪 Development & Testing

No third-party packages are required. From the repository root:

```bash
python3 -m unittest discover -s tests -t .   # unit + end-to-end + remote-script smoke (Linux)
ruff check .                                  # lint baseline (ruff.toml, py38 target)
scripts/ci/docker-smoke.sh                    # optional: compose build + HTTP guard checks
```

CI runs the same checks on every pull request: Python 3.8 (DSM 7.x bundled Python, which runs the remote collector) through 3.13 on Linux, plus Windows and macOS, and a Docker Compose smoke test.

Want to report a bug or send a pull request? Read [`CONTRIBUTING.md`](CONTRIBUTING.md) for the bug report checklist, project rules (Python 3.8 compatibility, stdlib only, read-only NAS side, CSP, three-language i18n) and the PR workflow.

---

## 📜 License

Distributed under the **[MIT License](LICENSE)**. Maintained with ❤️ by **[Nine-Security.INC](https://nine-security.com)**.
