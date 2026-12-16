"""【已停用，保留供參考】Gemini 分析步驟：原為漏洞與供應商情報加上 AI 摘要與建議行動。
2026-12-17 起改由 Muse 排程爬取+分析+上傳，GitHub Actions 已停用、
本程式不再由 Actions 執行，也不需要 GEMINI_API_KEY。

原則：
- 僅根據每筆資料的來源欄位摘要，不補造來源未提供的細節；頁面標示「AI 摘要（Gemini，僅依來源文字）」。
- 快取：data/ai-cache.json，以「區塊 + prompt 版本 + 項目 id + 來源文字欄位雜湊」為鍵；
  來源文字未變不重複呼叫 API。prompt 改版時調高該區塊 PROMPT_VERSIONS，
  舊分析自動失效重產（其他區塊不受影響）。
  （fetch 步驟每次重建 items，ai 欄位靠快取還原，避免重複花費額度。）
- 每輪呼叫上限 MAX_CALLS（預設 40），呼叫間隔 PACE_SECONDS，尊重免費額度。
- 無 GEMINI_API_KEY：優雅跳過（status=skipped_no_key），不讓 workflow 失敗。
- API 失敗/限流：保留既有分析，data 檔標 analysis_status=partial/failed 與錯誤，
  不把失敗呈現為成功；本程式永遠以 exit 0 結束（分析是加值步驟，不擋資料更新）。
僅用 Python 標準函式庫。
"""
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ROOT, iso_taipei  # noqa: E402

MODEL = os.environ.get("GEMINI_MODEL", "gemini-3-flash-preview")
API_URL = ("https://generativelanguage.googleapis.com/v1beta/models/"
           f"{MODEL}:generateContent")
MAX_CALLS = int(os.environ.get("GEMINI_MAX_CALLS", "40"))
PACE_SECONDS = float(os.environ.get("GEMINI_PACE_SECONDS", "2"))
CACHE_PATH = "data/ai-cache.json"
TARGETS = ("data/vulns.json", "data/vendors.json")
# prompt 版本（per-section）：改 prompt 時調高該區塊版本，快取鍵隨之改變、
# 舊分析自動失效重產；未改版的區塊快取照常命中。
# vulns v2（2026-12-17）：改為白話簡易中文說明（是什麼/影響誰/攻擊者能做什麼/是否已遭利用）。
PROMPT_VERSIONS = {"vulns": 2, "vendors": 1}
# 參與快取雜湊與 prompt 的來源文字欄位（依檔案不同取交集）
SOURCE_FIELDS = ("id", "kind", "product", "category", "title", "published", "date",
                 "cvss", "affected", "cause", "impact", "summary", "action",
                 "due_date", "ransomware", "source_name", "source_url")


def item_id(item):
    if item.get("id"):
        return str(item["id"])
    return f"{item.get('source_url', '')}|{item.get('title', '')}"


def source_text(item):
    return {k: item[k] for k in SOURCE_FIELDS if item.get(k) not in (None, "")}


def section_of(rel_path):
    return Path(rel_path).stem  # data/vulns.json -> "vulns"


def cache_key(item, section="vulns"):
    version = PROMPT_VERSIONS.get(section, 1)
    payload = (f"{section}:prompt-v{version}\n" + item_id(item) + "\n"
               + json.dumps(source_text(item), ensure_ascii=False, sort_keys=True))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def build_prompt(item, section="vulns"):
    fields = json.dumps(source_text(item), ensure_ascii=False, indent=2)
    if section == "vulns":
        return (
            "你是台灣企業 IT 部門的情報助理。以下是一筆漏洞情報欄位（JSON），"
            "來自 CISA KEV 或 NIST NVD 官方來源。\n"
            "嚴格規則：只能根據這些欄位內容整理，不得加入欄位未提供的事實、版本、"
            "日期或影響推測；欄位寫「未提供」就是未知，不要臆測。"
            "英文欄位內容請翻成中文說明，不要整段照抄英文。\n"
            "請輸出 JSON，格式：{\"summary\": \"...\", \"action\": \"...\"}\n"
            "- summary：用白話簡易的繁體中文說明，讓非資安專長的主管也看得懂，"
            "避免術語堆疊，依序講清楚四件事（欄位沒提到的就不要編）：\n"
            "  1. 這是什麼漏洞：一句話白話說明問題出在哪裡。\n"
            "  2. 影響誰：受影響的產品／版本（照欄位寫）。\n"
            "  3. 攻擊者能做什麼：具體後果，例如遠端執行程式、繞過登入、竊取資料、"
            "讓服務中斷（僅限欄位所述）。\n"
            "  4. 利用狀況：若 kind 欄位含「KEV」，明說「已被實際攻擊利用」；"
            "若 ransomware 欄位顯示已知勒索軟體利用，一併明說；"
            "若欄位未提及利用狀況，不要宣稱已被利用或未被利用。\n"
            "- action：具體下一步（1–2 句），例如升級到哪個版本、套用修補、"
            "停用某功能、檢查日誌——僅限欄位有寫的處置；"
            "欄位未提供修補版本或處置步驟時，寫「來源未提供修補版本，請查原廠公告」。\n"
            f"情報欄位：\n{fields}"
        )
    return (
        "你是台灣企業 IT 部門的情報助理。以下是從官方來源抓取的一筆情報欄位（JSON）。\n"
        "嚴格規則：只能根據這些欄位內容整理，不得加入欄位未提供的事實、版本、日期或影響推測；"
        "欄位寫「未提供」就是未知，不要臆測。\n"
        "請輸出 JSON，格式：{\"summary\": \"...\", \"action\": \"...\"}\n"
        "- summary：繁體中文簡潔摘要（1–3 句），說明這是什麼、影響什麼（僅限欄位所述）。\n"
        "- action：給 IT 主管的建議行動（1–2 句）；若欄位資訊不足以判斷，"
        "寫「來源未說明，無法判斷」。\n"
        f"情報欄位：\n{fields}"
    )


def parse_response(payload):
    """從 Gemini generateContent 回應取出 {summary, action}；格式不符回傳 None。"""
    try:
        text = payload["candidates"][0]["content"]["parts"][0]["text"]
    except (KeyError, IndexError, TypeError):
        return None
    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.startswith("json"):
            text = text[4:]
        text = text.strip()
    try:
        obj = json.loads(text)
    except ValueError:
        return None
    summary, action = obj.get("summary"), obj.get("action")
    if not (isinstance(summary, str) and summary.strip()
            and isinstance(action, str) and action.strip()):
        return None
    return {"summary": summary.strip(), "action": action.strip()}


def call_gemini(api_key, prompt, opener=None, timeout=60):
    body = json.dumps({
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"responseMimeType": "application/json",
                             "temperature": 0.2},
    }).encode("utf-8")
    req = urllib.request.Request(
        API_URL, data=body, method="POST",
        headers={"Content-Type": "application/json", "x-goog-api-key": api_key})
    open_fn = opener or urllib.request.urlopen
    with open_fn(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def apply_analysis(item, entry):
    item["ai_summary"] = entry["summary"]
    item["ai_action"] = entry["action"]
    item["ai_model"] = entry["model"]
    item["ai_generated_at"] = entry["generated_at"]


def analyze_file(rel_path, cache, api_key, budget, opener=None, sleep=time.sleep):
    """處理一個 data 檔；回傳 (status_dict, 剩餘 budget)。就地更新 cache 與檔案。"""
    p0 = ROOT / rel_path
    data = json.loads(p0.read_text(encoding="utf-8")) if p0.exists() else None
    if not data or not data.get("items"):
        return {"status": "skipped_no_data"}, budget
    items = data["items"]
    section = section_of(rel_path)
    cached = called = failed = 0
    errors = []
    for item in items:
        key = cache_key(item, section)
        if key in cache:
            apply_analysis(item, cache[key])
            cached += 1
            continue
        if not api_key:
            continue
        if budget <= 0:
            errors.append("已達每輪呼叫上限，餘下項目下輪再分析")
            break
        budget -= 1
        try:
            result = parse_response(call_gemini(
                api_key, build_prompt(item, section), opener=opener))
            if result is None:
                raise ValueError("Gemini 回應格式無法解析")
        except Exception as e:  # API 失敗/限流：保留既有分析，不中斷
            failed += 1
            errors.append(f"{item_id(item)}: {type(e).__name__}: {e}"[:200])
            if isinstance(e, urllib.error.HTTPError) and e.code == 429:
                errors.append("Gemini 限流（429），本輪停止呼叫")
                break
            continue
        entry = {**result, "model": MODEL, "generated_at": iso_taipei()}
        cache[key] = entry
        apply_analysis(item, entry)
        called += 1
        if PACE_SECONDS > 0:
            sleep(PACE_SECONDS)
    if not api_key:
        status = "skipped_no_key"
    elif failed and not called:
        status = "failed"
    elif failed or errors:
        status = "partial"
    else:
        status = "ok"
    data["analysis_status"] = {
        "status": status, "model": MODEL, "checked_at": iso_taipei(),
        "cached": cached, "called": called, "failed": failed,
        "errors": errors[:5],
    }
    p = ROOT / rel_path
    tmp = p.with_suffix(".json.tmp")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, p)
    return data["analysis_status"], budget


def main():
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    cp = ROOT / CACHE_PATH
    cache = json.loads(cp.read_text(encoding="utf-8")) if cp.exists() else {}
    budget = MAX_CALLS
    for rel in TARGETS:
        status, budget = analyze_file(rel, cache, api_key, budget)
        print(f"{rel}: analysis {status['status']} "
              f"(cached={status.get('cached', 0)} called={status.get('called', 0)} "
              f"failed={status.get('failed', 0)})")
        for err in status.get("errors", []):
            print(f"  ! {err}")
    if not api_key:
        print("GEMINI_API_KEY 未設定，跳過 AI 分析（skipped_no_key）")
    p = ROOT / CACHE_PATH
    tmp = p.with_suffix(".json.tmp")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump(cache, f, ensure_ascii=False, indent=2, sort_keys=True)
    os.replace(tmp, p)
    return 0  # 分析失敗不擋 workflow；狀態已如實寫入 data 檔


if __name__ == "__main__":
    sys.exit(main())
