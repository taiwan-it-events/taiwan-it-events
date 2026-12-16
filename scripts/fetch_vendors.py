"""供應商/產品情報：依 config/sources.json 抓官方 RSS / GCP 狀態 JSON。
僅保留標題/日期/產品/分類/來源；英文敘述與通用影響/行動套話不收錄，
白話中文說明由 Muse 排程分析後寫入 ai_summary（具體處置才寫 ai_action）。"""
import sys
import xml.etree.ElementTree as ET
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (MISSING, clean_text, dedupe, fetch, fetch_json, fmt_date,
                    load_json, now_taipei, parse_date, write_data)

LOOKBACK_DAYS = 14
MAX_PER_SOURCE = 10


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
        out.append({
            "date": fmt_date(inc.get("begin") or inc.get("created")),
            "product": product["name"],
            "category": src.get("category", "服務健康"),
            "title": clean_text(inc.get("external_desc") or inc.get("service_name"), 200),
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
