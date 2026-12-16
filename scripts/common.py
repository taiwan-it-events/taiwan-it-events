"""共用工具：抓取、日期正規化、去重、資料寫入（抓取失敗不覆蓋舊資料）。僅用 Python 標準函式庫。"""
import json
import os
import re
import urllib.request
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TAIPEI = timezone(timedelta(hours=8))
MISSING = "未提供"
UA = "taiwan-it-events-dashboard/1.0 (+https://taiwan-it-events.github.io/taiwan-it-events/)"


def now_taipei():
    return datetime.now(TAIPEI)


def iso_taipei(dt=None):
    return (dt or now_taipei()).astimezone(TAIPEI).strftime("%Y-%m-%d %H:%M:%S %Z")


def load_json(path, default=None):
    p = ROOT / path
    if not p.exists():
        return default
    with p.open(encoding="utf-8") as f:
        return json.load(f)


def fetch(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def fetch_json(url, timeout=30):
    return json.loads(fetch(url, timeout).decode("utf-8", "replace"))


def parse_date(value):
    """正規化各種日期格式為 datetime（aware）；無法解析回傳 None。"""
    if not value:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=TAIPEI)
    s = str(value).strip()
    # ISO 8601
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        pass
    # RFC 822 (RSS pubDate)
    try:
        dt = parsedate_to_datetime(s)
        if dt:
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d", "%Y/%m/%d %H:%M", "%Y/%m/%d"):
        try:
            return datetime.strptime(s[:19], fmt).replace(tzinfo=TAIPEI)
        except ValueError:
            continue
    m = re.search(r"(\d{4})-(\d{2})-(\d{2})", s)
    if m:
        try:
            return datetime(int(m[1]), int(m[2]), int(m[3]), tzinfo=TAIPEI)
        except ValueError:
            return None
    return None


def fmt_date(value):
    dt = parse_date(value)
    return dt.astimezone(TAIPEI).strftime("%Y-%m-%d") if dt else MISSING


def clean_text(s, limit=300):
    if not s:
        return MISSING
    s = re.sub(r"<[^>]+>", " ", str(s))
    s = re.sub(r"\s+", " ", s).strip()
    if not s:
        return MISSING
    return s if len(s) <= limit else s[:limit].rstrip() + "…"


def field(value):
    """來源未提供的欄位一律標示「未提供」，不臆測。"""
    if value is None or (isinstance(value, str) and not value.strip()):
        return MISSING
    return value


def dedupe(items, key_fn):
    seen, out = set(), []
    for it in items:
        k = key_fn(it)
        if k in seen:
            continue
        seen.add(k)
        out.append(it)
    return out


def write_data(rel_path, items, source_status, extra=None):
    """寫入 data JSON。若全部來源失敗且已有舊資料：保留舊 items、標記 stale，不假裝更新成功。"""
    old = load_json(rel_path, {}) or {}
    all_failed = bool(source_status) and all(s["status"] == "failed" for s in source_status)
    stale = False
    if all_failed and old.get("items"):
        items = old["items"]
        stale = True
    data = {
        "generated_at": iso_taipei(),
        "timezone": "Asia/Taipei",
        "stale": stale,
        "source_status": source_status,
        "count": len(items),
        "items": items,
    }
    if extra:
        data.update(extra)
    p = ROOT / rel_path
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".json.tmp")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, p)
    return data
