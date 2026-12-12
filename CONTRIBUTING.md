# Contributing to NAS Sentinel

<p align="center">
  <b>English</b> | <a href="CONTRIBUTING.zh-TW.md">繁體中文</a>
</p>

Thanks for helping improve NAS Sentinel. Bug reports, documentation fixes, translations and code are all welcome. This guide explains how to report problems and how to get a change merged.

> **Found a security vulnerability?** Do **not** open a public issue. Follow [`SECURITY.md`](SECURITY.md) and report it privately.

## Table of contents

- [Ways to contribute](#ways-to-contribute)
- [Reporting a bug](#reporting-a-bug)
- [Suggesting a feature](#suggesting-a-feature)
- [Development setup](#development-setup)
- [Project rules](#project-rules)
- [Pull request workflow](#pull-request-workflow)
- [Releases](#releases)
- [License](#license)

## Ways to contribute

- **Report bugs** with the [bug report form](https://github.com/9-Security/NAS-Sentinel/issues/new?template=bug_report.yml).
- **Suggest features** with the [feature request form](https://github.com/9-Security/NAS-Sentinel/issues/new?template=feature_request.yml).
- **Improve documentation**: READMEs, `docs/USER_GUIDE*.md`, `docs/ARCHITECTURE*.md`. English and Traditional Chinese versions should stay in sync.
- **Improve translations**: the dashboard ships Traditional Chinese, English and Japanese (`I18N` in `nas-sentinel/static/app.js`).
- **Pick up an issue** labelled [`good first issue`](https://github.com/9-Security/NAS-Sentinel/labels/good%20first%20issue) or [`help wanted`](https://github.com/9-Security/NAS-Sentinel/labels/help%20wanted). Comment on it first so work is not duplicated.

## Reporting a bug

A good report lets us reproduce the problem without a round-trip. The bug report form asks for:

- NAS Sentinel version: shown next to the logo in the dashboard (for example `v0.1.0`); if you run from `main`, add `git rev-parse --short HEAD`
- How you run it: Windows `.bat` / auto-start, portable Python, `start-nas-sentinel.sh` (Linux / macOS) or Docker
- Your OS, Python version (`python --version`), Synology model and DSM version
- Steps to reproduce, expected result, actual result
- Logs:
  - Windows launcher: `nas-sentinel/data/launcher.log`
  - Server console / stderr output (lines such as `[http-guard]`, SSH or probe errors)
  - Docker: `docker compose logs`
  - Browser developer console errors, if the problem is in the dashboard

**Before you paste logs or screenshots, remove secrets:** the API token (`api_token.txt`, `Authorization: Bearer ...`), Cloudflare tokens, SSH private keys and passphrases, and any public IPs or hostnames you do not want to publish. Never attach `config.json`, `cloudflare_config.json` or live baseline files.

## Suggesting a feature

Describe the problem you want solved before the solution. NAS Sentinel deliberately keeps a **zero-footprint, read-only** model on the NAS (nothing is installed or modified on DSM) and a **localhost-first** model on the monitoring PC. Proposals that need packages on the NAS, writes to NAS storage, or exposing the dashboard to the network will need a strong case and a security discussion.

## Development setup

Requirements: Python 3.8 or newer and an OpenSSH client. **No third-party packages are needed** to run the app or the tests.

```bash
git clone https://github.com/9-Security/NAS-Sentinel.git
cd NAS-Sentinel

# Run the app (Linux / macOS); on Windows use start-nas-sentinel.bat
./start-nas-sentinel.sh
# Dashboard: http://127.0.0.1:8088
```

You can develop most of the UI and server without a NAS: use **Skip for now — open SOC offline** in the setup wizard.

### Tests and lint

Run these from the repository root before you open a pull request. CI runs the same checks.

```bash
python3 -m unittest discover -s tests -t .   # unit, end-to-end HTTP and remote-script smoke tests
python3 -m pip install "ruff==0.16.9"        # same version as CI
ruff check .                                 # lint (ruff.toml, py38 target)
shellcheck start-nas-sentinel.sh scripts/ci/*.sh   # if you changed shell scripts
scripts/ci/docker-smoke.sh                   # optional: needs Docker; builds compose and probes the HTTP guard
```

Some tests are platform-specific and skip themselves elsewhere: the remote-script smoke tests run only on Linux, and the launcher / Job Object tests only on Windows. CI covers Linux, Windows and macOS for you.

### CI matrix

Every pull request runs:

| Job | What it checks |
| --- | --- |
| Lint | ruff, every GitHub Action pinned to a full commit SHA, ShellCheck, PowerShell syntax |
| Test | Python 3.8 / 3.10 / 3.12 / 3.13 on Linux, Python 3.12 on Windows and macOS |
| Docker Compose smoke test | Image builds, dashboard reachable from the host, Bearer auth and DNS-rebinding guard |

All jobs must pass before merge.

## Project rules

These are the things reviewers check most often.

1. **Python 3.8 compatibility.** `collector_remote.py` and `inotify_stream_remote.py` run on DSM's bundled Python 3.8. Avoid newer syntax and APIs there (for example `match`, `X | Y` type unions, `str.removeprefix`). `ruff.toml` targets `py38` for the whole repository.
2. **Standard library only.** Do not add runtime dependencies. If you think one is unavoidable, open an issue first.
3. **The NAS side stays read-only.** Remote scripts must never write to NAS storage, install packages or change DSM settings.
4. **Security defaults do not regress.** Keep the `127.0.0.1` default bind, Bearer auth on `/api/*`, the request guard in `http_guard.py`, and the response security headers. Changes to these need a test and a note in `SECURITY.md`.
5. **Frontend CSP.** No inline `<script>`, no inline event handlers (`onclick=` etc.) and no `javascript:` URLs. Use `data-action` / `data-change-action` / `data-input-action` and register the handler in `UI_ACTIONS` in `app.js`. `tests/test_frontend_csp.py` enforces this.
6. **Translations.** New user-visible text gets keys for all three languages (`zh-TW`, `en`, `jp`) in `I18N`. EN and JP must not fall back to Chinese.
7. **Cross-platform launchers.** Windows `.bat` files use CRLF line endings (`.gitattributes` handles this). Test path handling with spaces, parentheses and non-ASCII characters where relevant.
8. **No private data in commits.** Never commit `config.json`, `api_token.txt`, `ssh_known_hosts`, event history or live baselines; only `*.example.json` templates are tracked (see `.gitignore`).
9. **Docs in both languages.** When you change behaviour described in the docs, update the English and Traditional Chinese versions together. If you cannot write one of them, say so in the PR and a maintainer will help.

## Pull request workflow

1. For anything beyond a small fix, open or comment on an issue first so we can agree on the approach.
2. Fork the repository and create a branch from `main` (for example `fix/inotify-pollhup`). Keep **one issue per branch and per pull request**.
3. Make focused commits. We use a [Conventional Commits](https://www.conventionalcommits.org/)-style subject: `fix(windows): ...`, `feat(ui): ...`, `docs: ...`, `test: ...`, `ci: ...`.
4. Add or update tests for behaviour changes.
5. Add an entry under `## [Unreleased]` in [`CHANGELOG.md`](CHANGELOG.md) for user-visible changes ([Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format: Added / Changed / Fixed / Security).
6. Open the pull request, fill in the template, and link the issue with `Fixes #123`.
7. Wait for CI to pass on all platforms and for a maintainer review. Please address review comments by pushing new commits rather than force-pushing, so the review history stays readable.

## Releases

Maintainers cut releases from `main` using [Semantic Versioning](https://semver.org/). To release `X.Y.Z`:

1. In one pull request, set `__version__` in `nas-sentinel/server.py` to `X.Y.Z` and rename `## [Unreleased]` in `CHANGELOG.md` to `## [X.Y.Z] - YYYY-MM-DD` (keep an empty `## [Unreleased]` above it and update the compare links at the bottom). `tests/test_version.py` checks that the two match.
2. After it merges and CI is green on `main`, tag the merge commit `vX.Y.Z` and publish a GitHub Release whose notes are that CHANGELOG section.

## License

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE), the same license as the project.
