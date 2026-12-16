# 台灣科技活動、漏洞與產品情報

GitHub Pages 靜態網站，由 GitHub Actions 定時更新（不依賴個人電腦）。
原則：僅使用官方或可核實的公開來源；每筆附來源連結與資料更新時間；
來源未提供的欄位標示「未提供」，不捏造、不推測；抓取失敗如實標示，
全部來源失敗時保留上次成功資料並標記 stale，不呈現為成功更新。

## 三個資訊區與排程

| 頁面 | 內容 | 更新排程 |
|---|---|---|
| `events.html` 台灣研討會與工作坊 | 台灣舉辦/與台灣相關活動：基礎架構與雲端（AWS、GCP、Azure）、資安、AI、數位轉型 | 每日 08:00 Asia/Taipei（Actions cron `0 0 * * *` UTC） |
| `vulns.html` CVE／KEV／KVE 漏洞情報 | NVD 近 7 天 CVSS≥9.0 CVE + CISA KEV 最近收錄 30 筆，合併去重 | 每 4 小時（cron `0 */4 * * *`） |
| `vendors.html` 供應商／產品情報 | SAP、Microsoft 365、Azure、GCP、AWS、VMware、Omnissa、Fortinet FortiGate、Palo Alto Networks：服務健康、產品更新、安全公告 | 每日 08:00 Asia/Taipei |

兩個 workflow 也支援 `workflow_dispatch` 手動執行；資料無變更時不 commit。

## KVE 與 KEV 查證結論（2026-12-17）

兩者是不同系統，本站不混用名稱：

- **KEV** = CISA **Known Exploited Vulnerabilities**（已知遭利用漏洞）目錄，美國 CISA 維護，
  收錄有可靠證據已遭實際利用的 CVE，官方 JSON feed 公開：
  `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`。本站自動蒐集。
- **KVE** = **Korea Vulnerabilities and Exposures**，韓國 KISA/KrCERT 管理的漏洞編號系統
  （格式如 `KVE-2025-0750`），官方入口 https://knvd.krcert.or.kr 。
  查證結果：KVE 條目多未公開（bug bounty 政策下受影響產品與影響不揭露），
  **無公開的機器可讀 feed/API**，因此本站**不自動蒐集 KVE、不捏造 KVE 資料**，
  僅在漏洞頁說明並連結官方入口。若日後 KISA 公開 feed，可在 `config/sources.json` 新增來源。

## 來源清單（2026-12-17 逐一實測）

自動抓取（官方公開來源，實測可用）：

- 漏洞：CISA KEV JSON、NIST NVD API 2.0（無金鑰；僅查近 7 天 CRITICAL 並過濾 CVSS≥9.0，控制量並尊重 rate limit）
- Microsoft 365 服務健康 RSS、Microsoft 365 Blog RSS、Azure 狀態 RSS、Azure Blog RSS
- Google Cloud 狀態事件 JSON（status.cloud.google.com/incidents.json）、Google Cloud Blog RSS
- AWS 服務健康 RSS、AWS What's New RSS
- SAP News RSS、VMware Blog RSS、Fortinet PSIRT RSS、Palo Alto Networks 安全公告 RSS 與 Blog RSS

實測失敗/無公開 feed（如實保留狀態或改為手動連結，不假裝抓取）：

- Omnissa Blog RSS（blogs.omnissa.com/feed/）：2026-12-17 實測連線被中斷；保留在設定中，
  頁面來源狀態會顯示「抓取失敗」，恢復後自動納入。
- Broadcom/VMware 安全公告、SAP Security Notes：無公開 RSS（後者需 SAP 帳號），
  僅在 `config/sources.json` 的 `manual_links` 放連結，不抓取需登入內容。
- 台灣活動：活動通（Accupass）、iThome 無公開的活動 feed/API 可自動蒐集台灣 IT 研討會，
  故活動採**人工核實清單** `config/events.json`，程式每日驗證日期、去重、移除過期活動。
  其餘兩區為自動抓取。定價/生命週期變更若官方未以 RSS 發布，可能不在供應商頁，
  請搭配各廠商定價/生命週期頁人工確認。

## 如何新增/移除產品、來源、活動

產品與來源清單以版本控管的 `config/sources.json` 管理，網站與抓取程式讀取該清單；
無網頁端即時編輯功能。改完 commit 後，下次排程即生效（也可手動觸發 workflow）。

- 新增產品：在 `products` 加一筆 `{id, name, enabled, sources:[{id,name,type,category,url,enabled}]}`，
  `type` 目前支援 `rss` 與 `gcp_incidents`。移除產品：刪除該筆或設 `"enabled": false`。
- 新增/移除來源：在該產品 `sources` 增刪，或設 `enabled: false` 暫停。
- 新增活動：在 `config/events.json` 的 `events` 加一筆，必填 `name`、`date`（YYYY-MM-DD 開頭）、
  `category`、`source_url`（可核實來源）；`location`/`fee`/`link` 沒有填 `null`，網站顯示「未提供」。
  無法核實（無名稱/日期解析失敗）與已過期活動會被程式移除並記錄在 data 的 `dropped`。
- 漏洞篩選門檻：`config/sources.json` → `vuln_sources` 的 `params`
  （`lookback_days`、`min_cvss`、`kev_recent`、`max_items`）。

## 資料處理規則

- 去重：活動以（名稱小寫＋日期）、漏洞以 CVE ID（KEV 與 NVD 同 ID 合併，CVSS 由 NVD 補）、
  供應商以（來源連結＋標題）去重。
- 過期：活動日期早於當日（Asia/Taipei）即下架；供應商僅保留近 14 天、每來源最多 10 筆。
- 缺漏欄位：一律顯示「未提供」。KEV 目錄本身不提供 CVSS，不補造；合併 NVD 後才顯示。
- 抓取失敗：單一來源失敗在頁面來源狀態標示「✗ 抓取失敗」與錯誤訊息；
  全部失敗時保留舊資料、標記 stale，workflow 仍可 commit 狀態變化但不會把空資料當成功。
- 影響/行動欄位：僅依來源內容與分類給通用建議；來源未說明影響時明確寫「來源未說明…需依連結評估」。

## Gemini AI 分析步驟

兩個 workflow 在抓取後執行 `scripts/analyze.py`，為漏洞與供應商情報每筆加上
AI 摘要與建議行動（`ai_summary`/`ai_action`/`ai_model`/`ai_generated_at`）。

- 模型：`gemini-3-flash-preview`（可用環境變數 `GEMINI_MODEL` 覆寫），
  以 `x-goog-api-key` header 呼叫 generateContent，要求 JSON 輸出。
- 標示政策：頁面明確標示「AI 摘要（Gemini，僅依來源文字）」與產生時間/模型，
  原始來源連結保留；prompt 嚴格限制僅根據來源欄位整理，資訊不足時
  建議行動寫「來源未說明，無法判斷」。AI 摘要僅供快速閱讀，以原文為準。
- 快取：`data/ai-cache.json`，以「項目 id＋來源文字欄位雜湊」為鍵；
  來源文字未變不重複呼叫（fetch 每輪重建 items，AI 欄位靠快取還原）。
- 額度控制：每輪最多 40 次呼叫（`GEMINI_MAX_CALLS`）、間隔 2 秒
  （`GEMINI_PACE_SECONDS`）；達上限餘下項目下輪再分析。
- 失敗行為：無金鑰時跳過（`analysis_status.status = skipped_no_key`）；
  API 失敗/限流（429 立即停止本輪）保留既有分析，狀態標 `partial`/`failed`
  與錯誤訊息寫入 data 檔，不呈現為成功；分析步驟永遠不讓 workflow 失敗。

### 設定 GEMINI_API_KEY（repo 管理員操作）

GitHub repo → Settings → Secrets and variables → Actions →
New repository secret：Name 填 `GEMINI_API_KEY`，Value 填 Gemini API 金鑰。
金鑰只存 GitHub Secrets，不得寫入 repo 任何檔案。未設定時網站照常更新，
只是沒有 AI 摘要。

## 本機執行與測試

```sh
python -m unittest discover -s tests -v   # 資料整理測試（去重/日期/過期/缺漏/合併）
python scripts/fetch_events.py            # 產生 data/events.json
python scripts/fetch_vulns.py             # 產生 data/vulns.json
python scripts/fetch_vendors.py           # 產生 data/vendors.json
python scripts/analyze.py                 # Gemini AI 分析（需 GEMINI_API_KEY，無金鑰自動跳過）
python -m http.server 8000                # 本機預覽
```

僅用 Python 標準函式庫，Actions 不需 pip 安裝。

## Pages / Actions 管理員設定（repo 設定）

- GitHub Pages：Settings → Pages → Source 選「Deploy from a branch」、Branch `main`、資料夾 `/ (root)`（已啟用則沿用）。
- Actions 寫入權限：Settings → Actions → General → Workflow permissions 選
  **「Read and write permissions」**，workflow 才能 commit 更新後的 `data/*.json`。
  （workflow 內已宣告 `permissions: contents: write`，但 repo 層級設定仍需允許。）
- 排程 workflow 僅在 default branch（main）上生效；fork 需自行啟用 Actions。
