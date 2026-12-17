# 台灣科技活動、漏洞與產品情報

GitHub Pages 靜態網站，僅負責呈現。資料由 Muse 排程爬取、整理分析後上傳
`data/*.json`（2026-12-17 起；原 GitHub Actions 定時更新已停用，見下）。
原則：僅使用官方或可核實的公開來源；每筆附來源連結與資料更新時間；
來源未提供的欄位標示「未提供」，不捏造、不推測；抓取失敗如實標示，
全部來源失敗時保留上次成功資料並標記 stale，不呈現為成功更新。

## 三個資訊區與排程

| 頁面 | 內容 | 更新排程 |
|---|---|---|
| `events.html` 台灣研討會與工作坊 | 台灣舉辦/與台灣相關活動：基礎架構與雲端（AWS、GCP、Azure）、資安、AI、數位轉型 | 每日 08:30 Asia/Taipei（Muse 排程） |
| `vulns.html` CVE／KEV 漏洞情報 | NVD 近 7 天 CVSS≥9.0 CVE + CISA KEV 最近收錄 30 筆，合併去重 | 每日 08:00／12:00／21:00 Asia/Taipei（Muse 排程） |
| `vendors.html` 供應商／產品情報 | 頂部「服務狀態」（Azure／Microsoft 365 事件）＋ SAP、Microsoft 365、Azure、GCP、AWS、VMware、Omnissa、Fortinet FortiGate、Palo Alto Networks：服務健康、產品更新、安全公告 | 供應商每日 08:30；服務狀態由監控排程更新（見下） |

## 工作流程（誰爬、誰整理、誰上傳）

- **Muse（排程）**：爬官方來源 → 整理分析（漏洞/供應商寫白話中文說明
  `ai_summary`，僅依來源文字；具體處置才寫 `ai_action`）→ 產生 `data/*.json`
  上傳到本 repo。漏洞每日 08:00／12:00／21:00，研討會＋供應商每日 08:30
  （Asia/Taipei）。
- **GitHub Pages**：僅呈現靜態頁面，讀 `data/*.json` 渲染，不做任何抓取或分析。
- **GitHub Actions**：已停用（repo Actions 設定中 disable）。`.github/workflows/`
  兩個 workflow 與 `scripts/analyze.py`（原 Gemini API 分析）保留供參考，
  不再執行、不需要 `GEMINI_API_KEY`；勿重新啟用（會產生 Gemini API 費用）。
- 頁面呈現原則：不顯示英文敘述，不顯示通用套話（影響/行動模板句）；
  沒有具體處置資訊就不顯示處置欄。

## 服務狀態（Azure／Microsoft 365 事件）

供應商頁頂部「服務狀態」區塊呈現 `data/incidents.json`：Azure 與
Microsoft 365 影響台灣（或全球性）的服務事件，每筆含事件 ID、產品、
中文標題、狀態（進行中／監控中／已恢復）、開始與更新時間、台灣影響
標示、白話中文說明與官方來源連結。無進行中事件時顯示「目前無進行中
事件」，並列近期已恢復事件。

- 維護：由 Muse 的 Azure／M365 監控排程維護（每 2 小時檢查微軟官方
  狀態頁 status.cloud.microsoft 與 azure.status.microsoft）；有影響台灣
  或全球性事件新增、狀態變更或恢復時，更新 `data/incidents.json`
  （含 `generated_at`）並上傳，頁面即呈現最新狀態。僅限其他區域、
  不影響台灣的事件不列入。
- 欄位：`{generated_at, items:[{id, product, title_zh, status, started_at,
  updated_at, taiwan_impact, taiwan_note, summary_zh, source_url}]}`。
  說明僅依官方公告文字，不推測未公布的範圍或時間。

## 漏洞情報範圍

本站漏洞區涵蓋 CVE（NIST NVD）與 CISA KEV（Known Exploited Vulnerabilities，已知遭利用漏洞目錄，官方 JSON feed 自動蒐集）；標「已知遭利用」者為 CISA 確認已被實際攻擊利用。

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
無網頁端即時編輯功能。改完 commit 後，Muse 下次排程更新即生效。

- 新增產品：在 `products` 加一筆 `{id, name, enabled, sources:[{id,name,type,category,url,enabled}]}`，
  `type` 目前支援 `rss` 與 `gcp_incidents`。移除產品：刪除該筆或設 `"enabled": false`。
- 新增/移除來源：在該產品 `sources` 增刪，或設 `enabled: false` 暫停。
- 新增活動：在 `config/events.json` 的 `events` 加一筆，必填 `name`、`date`（YYYY-MM-DD 開頭）、
  `category`、`source_url`（可核實來源）；`location`/`fee`/`link` 沒有填 `null`，網站顯示「未提供」。
  無法核實（無名稱/日期解析失敗）與已過期活動會被程式移除並記錄在 data 的 `dropped`。
- 漏洞篩選門檻：`config/sources.json` → `vuln_sources` 的 `params`
  （`lookback_days`、`min_cvss`、`kev_recent`、`max_items`）。

## 關注項目篩選與維護（watched products）

漏洞與供應商情報量大，兩頁上方都有「只看關注項目」勾選篩選：主開關開啟後，
只顯示命中已勾選關注項目的項目；每項產品旁顯示目前符合筆數，卡片上以
「關注：產品名」標籤標示命中的產品。預設主開關關閉（全部顯示），勾選狀態
存在瀏覽器 localStorage，下次開啟沿用。

- 清單設定：`config/watched-products.json`，每項 `{id, name, keywords[]}`。
  目前清單（14 項）：SAP、Microsoft 365、Azure、GCP、AWS、VMware、Omnissa、
  Fortinet FortiGate、Palo Alto Networks、微軟、Windows、Linux、CISCO、Radware。
  「微軟」為較廣類別，會同時命中 Microsoft 365／Azure 相關項目。
- 對應（mapping）規則：關鍵字不分大小寫、子字串包含即命中。漏洞頁比對
  受影響產品（`affected`）與白話說明（`ai_summary`）；供應商頁比對產品欄位
  （`product`）。例如 VMware 以 `vmware`/`vcenter`/`esxi`/`vsphere` 命中，
  Fortinet FortiGate 以 `fortigate`/`fortios`/`fortinet` 命中。關鍵字太短
  （如 `sap`、`aws`）可能誤命中其他文字，調整時請留意。
- 維護方式：關注項目清單由 Muse 維護（公開網站不提供維護頁）。需要新增/
  移除產品或調整關鍵字時告知 Muse，更新 `config/watched-products.json`
  並上傳後，兩頁篩選共用同一份清單。

## 資料處理規則

- 去重：活動以（名稱小寫＋日期）、漏洞以 CVE ID（KEV 與 NVD 同 ID 合併，CVSS 由 NVD 補）、
  供應商以（來源連結＋標題）去重。
- 過期：活動日期早於當日（Asia/Taipei）即下架；供應商僅保留近 14 天、每來源最多 10 筆。
- 缺漏欄位：一律顯示「未提供」。KEV 目錄本身不提供 CVSS，不補造；合併 NVD 後才顯示。
- 抓取失敗：單一來源失敗在頁面以中性文字標示「部分來源暫時無法取得」；
  全部失敗時保留舊資料、標記 stale，workflow 仍可 commit 狀態變化但不會把空資料當成功。
- 呈現欄位：不收錄英文敘述（NVD/KEV description、RSS summary）與通用影響/行動套話；
  白話中文說明由 Muse 分析後寫入 `ai_summary`，具體處置才寫 `ai_action`，
  通用句（「來源未提供…」「確認本公司…」等）一律不顯示。

## 白話中文說明（Muse 分析）

漏洞與供應商每筆的白話說明（`ai_summary`）由 Muse 排程分析時寫入，
頁面標示「白話說明（僅依來源文字）」，原始來源連結保留，以原文為準。

- 漏洞說明講清楚四件事：這是什麼漏洞、影響誰、攻擊者能做什麼（具體後果）、
  是否已被實際攻擊利用（KEV 明說）。具體處置（升級版本/修補/停用/查日誌）
  才寫 `ai_action`；來源未提供處置時不寫、不顯示，不用套話湊字。
- 原 `scripts/analyze.py` 的 Gemini API 分析已停用（費用考量），保留供參考；
  不需要設定 `GEMINI_API_KEY` secret。

## 本機執行與測試

```sh
python -m unittest discover -s tests -v   # 資料整理測試（去重/日期/過期/缺漏/合併）
python scripts/fetch_events.py            # 產生 data/events.json
python scripts/fetch_vulns.py             # 產生 data/vulns.json
python scripts/fetch_vendors.py           # 產生 data/vendors.json
# scripts/analyze.py 為已停用的 Gemini 分析，保留供參考，不需執行
python -m http.server 8000                # 本機預覽
```

僅用 Python 標準函式庫，不需 pip 安裝。

## Pages / Actions 管理員設定（repo 設定）

- GitHub Pages：Settings → Pages → Source 選「Deploy from a branch」、Branch `main`、資料夾 `/ (root)`（已啟用則沿用）。Pages 僅呈現，不需其他設定。
- GitHub Actions：已停用（Settings → Actions → General → Disable actions，
  或逐一 disable 兩個 workflow）。資料更新由 Muse 排程上傳，不依賴 Actions；
  勿重新啟用 workflow（會執行已停用的 Gemini 分析並產生 API 費用）。
