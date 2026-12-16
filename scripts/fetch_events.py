"""台灣研討會與工作坊：讀 config/events.json 人工核實清單，驗證、去重、移除過期，寫 data/events.json。
台灣 IT 活動無可靠官方公開 feed（2026-12-17 查證），故不自動抓取未核實活動；新增活動編輯 config/events.json。"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import MISSING, dedupe, field, load_json, now_taipei, parse_date, write_data


def process_events(raw_events, today=None):
    today = (today or now_taipei()).date()
    items, dropped = [], []
    for e in raw_events:
        name = (e.get("name") or "").strip()
        dt = parse_date(e.get("date"))
        if not name or dt is None:
            dropped.append({"name": name or MISSING, "reason": "名稱或日期無法核實"})
            continue
        if dt.date() < today:
            dropped.append({"name": name, "reason": "已過期"})
            continue
        items.append({
            "name": name,
            "theme": field(e.get("theme")),
            "date": e.get("date"),
            "date_iso": dt.date().isoformat(),
            "location": field(e.get("location")),
            "category": field(e.get("category")),
            "fee": field(e.get("fee")),
            "link": e.get("link") or None,
            "source_url": e.get("source_url") or None,
            "source_name": field(e.get("source_name")),
        })
    items = dedupe(items, lambda x: (x["name"].lower(), x["date_iso"]))
    items.sort(key=lambda x: x["date_iso"])
    return items, dropped


def main():
    cfg = load_json("config/events.json", {}) or {}
    items, dropped = process_events(cfg.get("events", []))
    status = [{"id": "curated", "name": "人工核實活動清單 config/events.json",
               "status": "ok", "detail": f"收錄 {len(items)} 筆，移除 {len(dropped)} 筆（過期/無法核實）"}]
    data = write_data("data/events.json", items, status, {"dropped": dropped})
    print(f"events: {data['count']} items, dropped {len(dropped)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
