# 參與貢獻 NAS Sentinel

<p align="center">
  <a href="CONTRIBUTING.md">English</a> | <b>繁體中文</b>
</p>

感謝您協助改善 NAS Sentinel。我們歡迎問題回報、文件修正、翻譯與程式碼貢獻。本文說明如何回報問題，以及如何讓您的變更被合併。

> **發現安全漏洞？** 請**不要**開公開 issue，請依照 [`SECURITY.md`](SECURITY.md) 以私下管道回報。

## 目錄

- [貢獻方式](#貢獻方式)
- [回報錯誤](#回報錯誤)
- [功能建議](#功能建議)
- [開發環境](#開發環境)
- [專案規範](#專案規範)
- [Pull Request 流程](#pull-request-流程)
- [版本發行](#版本發行)
- [授權](#授權)

## 貢獻方式

- **回報錯誤**：使用 [錯誤回報表單](https://github.com/9-Security/NAS-Sentinel/issues/new?template=bug_report.yml)。
- **功能建議**：使用 [功能建議表單](https://github.com/9-Security/NAS-Sentinel/issues/new?template=feature_request.yml)。
- **改善文件**：README、`docs/USER_GUIDE*.md`、`docs/ARCHITECTURE*.md`。英文與繁體中文版本應保持同步。
- **改善翻譯**：儀表板提供繁體中文、英文、日文（`nas-sentinel/static/app.js` 中的 `I18N`）。
- **認領 issue**：標記為 [`good first issue`](https://github.com/9-Security/NAS-Sentinel/labels/good%20first%20issue) 或 [`help wanted`](https://github.com/9-Security/NAS-Sentinel/labels/help%20wanted) 的項目。開始前請先留言，避免重複作業。

## 回報錯誤

好的回報能讓我們不必來回詢問就能重現問題。錯誤回報表單會請您提供：

- NAS Sentinel 版本：儀表板 Logo 旁顯示的版本（例如 `v0.1.0`）；若使用 `main`，請一併附上 `git rev-parse --short HEAD`
- 執行方式：Windows `.bat`／開機自動啟動、可攜式 Python、`start-nas-sentinel.sh`（Linux／macOS）或 Docker
- 作業系統、Python 版本（`python --version`）、Synology 型號與 DSM 版本
- 重現步驟、預期結果、實際結果
- 日誌：
  - Windows 啟動器：`nas-sentinel/data/launcher.log`
  - 伺服器主控台／stderr 輸出（例如 `[http-guard]`、SSH 或探測錯誤）
  - Docker：`docker compose logs`
  - 若問題在儀表板，附上瀏覽器開發者工具 Console 的錯誤

**貼上日誌或截圖前請先移除機敏資訊**：API Token（`api_token.txt`、`Authorization: Bearer ...`）、Cloudflare Token、SSH 私鑰與密碼短語，以及不希望公開的對外 IP 或主機名稱。請勿附上 `config.json`、`cloudflare_config.json` 或實際的基準檔。

## 功能建議

請先描述您想解決的問題，再提出解法。NAS Sentinel 刻意維持兩個原則：NAS 端**零足跡、唯讀**（不在 DSM 安裝或修改任何東西），監控 PC 端**預設只綁定本機**。需要在 NAS 安裝套件、寫入 NAS 儲存空間，或將儀表板暴露到網路的提案，需要充分理由並經過安全討論。

## 開發環境

需求：Python 3.8 以上與 OpenSSH 用戶端。執行程式與測試**不需要任何第三方套件**。

```bash
git clone https://github.com/9-Security/NAS-Sentinel.git
cd NAS-Sentinel

# 執行（Linux／macOS）；Windows 請使用 start-nas-sentinel.bat
./start-nas-sentinel.sh
# 儀表板：http://127.0.0.1:8088
```

沒有 NAS 也能開發大部分 UI 與伺服器功能：在設定精靈中按 **稍後設定，先進入戰情室**。

### 測試與 Lint

開 Pull Request 前，請在 repository 根目錄執行以下檢查。CI 會執行相同的檢查。

```bash
python3 -m unittest discover -s tests -t .   # 單元測試、端對端 HTTP 測試、遠端腳本 smoke test
python3 -m pip install "ruff==0.16.9"        # 與 CI 相同版本
ruff check .                                 # Lint（ruff.toml，目標 py38）
shellcheck start-nas-sentinel.sh scripts/ci/*.sh   # 若有修改 shell 腳本
scripts/ci/docker-smoke.sh                   # 選用：需要 Docker；建置 compose 並測試 HTTP guard
```

部分測試只在特定平台執行，其他平台會自動略過：遠端腳本 smoke test 只在 Linux 執行，啟動器／Job Object 測試只在 Windows 執行。CI 會替您涵蓋 Linux、Windows、macOS。

### CI 矩陣

每個 Pull Request 都會執行：

| Job | 檢查內容 |
| --- | --- |
| Lint | ruff、所有 GitHub Action 釘選完整 commit SHA、ShellCheck、PowerShell 語法 |
| Test | Linux 上 Python 3.8／3.10／3.12／3.13，Windows 與 macOS 上 Python 3.12 |
| Docker Compose smoke test | 映像可建置、主機可連到儀表板、Bearer 驗證與 DNS rebinding 防護 |

所有 Job 通過後才能合併。

## 專案規範

以下是審查時最常檢查的項目。

1. **相容 Python 3.8。** `collector_remote.py` 與 `inotify_stream_remote.py` 在 DSM 內建的 Python 3.8 上執行，請避免較新的語法與 API（例如 `match`、`X | Y` 型別聯集、`str.removeprefix`）。`ruff.toml` 對整個 repository 以 `py38` 為目標。
2. **只用標準函式庫。** 不新增執行期相依套件。若認為無法避免，請先開 issue 討論。
3. **NAS 端維持唯讀。** 遠端腳本絕不能寫入 NAS 儲存空間、安裝套件或變更 DSM 設定。
4. **安全預設不得退化。** 維持預設綁定 `127.0.0.1`、`/api/*` 的 Bearer 驗證、`http_guard.py` 的請求防護與回應安全標頭。變更這些項目需附測試，並更新 `SECURITY.md`。
5. **前端 CSP。** 不使用 inline `<script>`、inline 事件處理器（`onclick=` 等）與 `javascript:` URL。請使用 `data-action`／`data-change-action`／`data-input-action`，並在 `app.js` 的 `UI_ACTIONS` 註冊處理函式。`tests/test_frontend_csp.py` 會強制檢查。
6. **翻譯。** 新增的使用者可見文字，需在 `I18N` 中提供三種語言（`zh-TW`、`en`、`jp`）的 key。英文與日文不得退回顯示中文。
7. **跨平台啟動器。** Windows `.bat` 檔使用 CRLF 換行（由 `.gitattributes` 處理）。涉及路徑處理時，請測試含空白、括號與非 ASCII 字元的路徑。
8. **不提交私人資料。** 絕不提交 `config.json`、`api_token.txt`、`ssh_known_hosts`、事件紀錄或實際基準檔；只追蹤 `*.example.json` 範本（見 `.gitignore`）。
9. **文件雙語。** 變更了文件所描述的行為時，請同時更新英文與繁體中文版本。若無法撰寫其中一種語言，請在 PR 中註明，維護者會協助。

## Pull Request 流程

1. 小修正以外的變更，請先開 issue 或在既有 issue 留言，先對做法取得共識。
2. Fork repository，從 `main` 建立分支（例如 `fix/inotify-pollhup`）。**一個 issue 對應一個分支與一個 Pull Request。**
3. Commit 保持聚焦。標題採用 [Conventional Commits](https://www.conventionalcommits.org/) 風格：`fix(windows): ...`、`feat(ui): ...`、`docs: ...`、`test: ...`、`ci: ...`。
4. 行為變更請新增或更新測試。
5. 使用者可見的變更，請在 [`CHANGELOG.md`](CHANGELOG.md) 的 `## [Unreleased]` 下新增條目（[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) 格式：Added／Changed／Fixed／Security）。CHANGELOG 以英文撰寫。
6. 開啟 Pull Request、填寫範本，並以 `Fixes #123` 連結 issue。
7. 等待所有平台的 CI 通過與維護者審查。回應審查意見時請推送新的 commit，不要 force-push，以保留審查紀錄。

## 版本發行

維護者依 [語意化版本](https://semver.org/lang/zh-TW/) 從 `main` 發行。發行 `X.Y.Z` 的步驟：

1. 在同一個 Pull Request 中，將 `nas-sentinel/server.py` 的 `__version__` 設為 `X.Y.Z`，並把 `CHANGELOG.md` 的 `## [Unreleased]` 改為 `## [X.Y.Z] - YYYY-MM-DD`（其上保留一個空的 `## [Unreleased]`，並更新檔尾的比較連結）。`tests/test_version.py` 會檢查兩者一致。
2. 合併且 `main` 的 CI 通過後，在該合併 commit 建立 `vX.Y.Z` tag，並發布 GitHub Release，內容即該段 CHANGELOG。

## 授權

提交貢獻即表示您同意您的貢獻以本專案相同的 [MIT 授權](LICENSE) 釋出。
