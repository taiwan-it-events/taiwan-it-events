"""供應商/產品情報：依 config/sources.json 抓官方 RSS / GCP 狀態 JSON。
影響與行動僅依來源內容；來源未說明影響時明確標示，不推測。"""
import sys
import xml.etree.ElementTree as ET
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (MISSING, clean_text, dedupe, fetch, fetch_json, fmt_date,
                    load_json, now_taipei, parse_date, write_data)

LOOKBACK_DAYS = 14
MAX_PER_SOURCE = 10
IMPACT_UNKNOWN = "來源未說明對本公司環境的影響，需依來源連結評估（是否使用受影響服務/版本）。"
ACTION_BY_CATEGORY = {
    "服務健康": "確認本公司是否使用受影響服務/區域；若受影響，通知使用者並追蹤官方狀態頁至恢復。",
    "安全公告": "盤點是否使用受影響產品/版本，依公告評估更新或緩解時程。",
    "產品更新": "評估是否影響現有架構、授權或成本；必要時排入變更/採購評估。",
}


def parse_rss(raw):
    root = ET.fromstring(raw)
    items = []
    for it in root.iter("item"):
        get = lambda tag: (it.findtext(tag) or "").strip()
        items.append({"title": get("title"), "link": get("link"),
                      "date": get("pubDate") or get("{http://purl.org/dc/elements/1.1/}date"),
                      "summary": get("description")})
    if not items:  # Atom
        ns = {"a": "http://www.w3.org/2005/Atom"}
        for e in root.findall(".//a:entry", ns):
            link = e.find("a:link", ns)
            items.append({"title": (e.findtext("a:title", "", ns) or "").strip(),
                          "link": link.get("href", "") if link is not None else "",
                          "date": e.findtext("a:updated", "", ns) or e.findtext("a:published", "", ns),
                          "summary": e.findtext("a:summary", "", ns) or ""})
    return items


def rss_items(product, src, cutoff):
    out = []
    for it in parse_rss(fetch(src["url"])):
        dt = parse_date(it["date"])
        if not it["title"] or not it["link"]:
            continue
        if dt and dt < cutoff:
            continue
        out.append({
            "date": fmt_date(it["date"]),
            "product": product["name"],
            "category": src.get("category", MISSING),
            "title": clean_text(it["title"], 200),
            "summary": clean_text(it["summary"], 280),
            "impact": IMPACT_UNKNOWN,
            "action": ACTION_BY_CATEGORY.get(src.get("category"), "依來源連結評估。"),
            "source_url": it["link"],
            "source_name": src["name"],
        })
        if len(out) >= MAX_PER_SOURCE:
            break
    return out


def gcp_items(product, src, cutoff):
    out = []
    for inc in fetch_json(src["url"], timeout=60):
        dt = parse_date(inc.get("begin") or inc.get("created"))
        if dt and dt < cutoff:
            continue
        updates = inc.get("updates") or []
        latest = updates[-1].get("text") if updates else None
        out.append({
            "date": fmt_date(inc.get("begin") or inc.get("created")),
            "product": product["name"],
            "category": src.get("category", "服務健康"),
            "title": clean_text(inc.get("external_desc") or inc.get("service_name"), 200),
            "summary": clean_text(latest or inc.get("external_desc"), 280),
            "impact": IMPACT_UNKNOWN,
            "action": ACTION_BY_CATEGORY["服務健康"],
            "source_url": f"https://status.cloud.google.com/incidents/{inc.get('id')}",
            "source_name": src["name"],
        })
        if len(out) >= MAX_PER_SOURCE:
            break
    return out


def main():
    cfg = load_json("config/sources.json", {}) or {}
    cutoff = now_taipei() - timedelta(days=LOOKBACK_DAYS)
    items, status = [], []
    for product in cfg.get("products", []):
        if not product.get("enabled", True):
            continue
        for src in product.get("sources", []):
            if not src.get("enabled", True):
                continue
            try:
                got = (gcp_items if src["type"] == "gcp_incidents" else rss_items)(product, src, cutoff)
                items.extend(got)
                status.append({"id": src["id"], "name": f"{product['name']}｜{src['name']}",
                               "status": "ok", "detail": f"近 {LOOKBACK_DAYS} 天 {len(got)} 筆"})
            except Exception as e:
                status.append({"id": src["id"], "name": f"{product['name']}｜{src['name']}",
                               "status": "failed", "detail": f"{type(e).__name__}: {e}"})
    items = dedupe(items, lambda x: (x["source_url"], x["title"].lower()))
    items.sort(key=lambda x: x["date"], reverse=True)
    extra = {"filter_note": f"收錄近 {LOOKBACK_DAYS} 天、每來源最多 {MAX_PER_SOURCE} 筆。定價/生命週期變更若官方未以 RSS 發布，可能不在此列，請見 README 的手動連結。"}
    data = write_data("data/vendors.json", items, status, extra)
    ok = sum(s["status"] == "ok" for s in status)
    print(f"vendors: {data['count']} items, stale={data['stale']}, sources ok={ok}/{len(status)}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
