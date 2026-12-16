"""漏洞情報：CISA KEV（已知遭利用）+ NIST NVD 近期高 CVSS CVE，合併去重。
僅保留識別碼/日期/CVSS/受影響產品/CWE/期限/來源；英文敘述與通用處置套話不收錄，
白話中文說明由 Muse 排程分析後寫入 ai_summary（具體處置才寫 ai_action）。"""
import sys
import urllib.parse
from datetime import timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (MISSING, dedupe, fetch_json, field, fmt_date,
                    load_json, now_taipei, parse_date, write_data)

KEV_PAGE = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"


def severity_label(score):
    """CVSS 分數 → 白話嚴重程度；無分數回傳 None（不顯示，不臆測）。"""
    if score is None:
        return None
    if score >= 9.0:
        return "重大"
    if score >= 7.0:
        return "高"
    if score >= 4.0:
        return "中"
    if score > 0:
        return "低"
    return "無"


def kev_items(catalog, recent=30):
    vulns = sorted(catalog.get("vulnerabilities", []),
                   key=lambda v: v.get("dateAdded", ""), reverse=True)[:recent]
    items = []
    for v in vulns:
        items.append({
            "id": v.get("cveID"),
            "kind": "CISA KEV（已知遭利用）",
            "published": fmt_date(v.get("dateAdded")),
            "published_label": "KEV 收錄日期",
            "cvss": MISSING,  # KEV 目錄本身不提供 CVSS，不補造
            "affected": field(" / ".join(x for x in [v.get("vendorProject"), v.get("product")] if x)),
            "cause": field(", ".join(v.get("cwes") or [])),
            "due_date": fmt_date(v.get("dueDate")),
            "ransomware": {"Known": "已知遭勒索軟體利用"}.get(
                v.get("knownRansomwareCampaignUse"), MISSING),
            "source_url": KEV_PAGE,
            "source_name": "CISA KEV Catalog",
        })
    return items


def nvd_cvss(cve):
    metrics = cve.get("metrics", {})
    for key, ver in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"),
                     ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        arr = metrics.get(key) or []
        if arr:
            d = arr[0].get("cvssData", {})
            if d.get("baseScore") is not None:
                return d["baseScore"], d.get("version", ver), d.get("baseSeverity", MISSING)
    return None, None, None


def nvd_affected(cve):
    names = []
    for cfg in cve.get("configurations", [])[:3]:
        for node in cfg.get("nodes", [])[:3]:
            for m in node.get("cpeMatch", [])[:5]:
                parts = (m.get("criteria") or "").split(":")
                if len(parts) > 5:
                    names.append(f"{parts[3]} {parts[4]} {parts[5]}".replace("_", " "))
    return "; ".join(sorted(set(names))[:6]) or MISSING


def nvd_items(payload, min_cvss=9.0):
    items = []
    for entry in payload.get("vulnerabilities", []):
        cve = entry.get("cve", {})
        score, ver, sev = nvd_cvss(cve)
        if score is None or score < min_cvss:
            continue
        cwes = sorted({d.get("value") for w in cve.get("weaknesses", [])
                       for d in w.get("description", []) if d.get("value")})
        refs = [r.get("url") for r in cve.get("references", []) if r.get("url")]
        items.append({
            "id": cve.get("id"),
            "kind": "CVE（NVD）",
            "published": fmt_date(cve.get("published")),
            "published_label": "CVE 公開日期",
            "cvss": f"{score}（CVSS v{ver}，{sev}）",
            "cvss_score": score,
            "severity": severity_label(score),
            "affected": nvd_affected(cve),
            "cause": field(", ".join(cwes)),
            "due_date": MISSING,
            "ransomware": MISSING,
            "source_url": f"https://nvd.nist.gov/vuln/detail/{cve.get('id')}",
            "source_name": "NIST NVD",
            "references": refs[:3],
        })
    return items


def merge(kev, nvd):
    """同 CVE 合併：KEV 為主，補上 NVD 的 CVSS/受影響版本；不覆蓋 KEV 已提供的欄位。"""
    by_id = {i["id"]: dict(i) for i in kev}
    for n in nvd:
        if n["id"] in by_id:
            k = by_id[n["id"]]
            k["kind"] = "CISA KEV（已知遭利用）＋ CVE（NVD）"
            if k["cvss"] == MISSING:
                k["cvss"] = n["cvss"]
                k["cvss_score"] = n.get("cvss_score")
                k["severity"] = n.get("severity")
            if n.get("affected") != MISSING:
                k["affected"] = k["affected"] + "；NVD CPE：" + n["affected"]
            k.setdefault("references", n.get("references", []))
        else:
            by_id[n["id"]] = n
    items = dedupe(list(by_id.values()), lambda x: x["id"])
    items.sort(key=lambda x: (x["published"], x.get("cvss_score") or 0), reverse=True)
    return items


def main():
    cfg = load_json("config/sources.json", {}) or {}
    params = {}
    status, kev, nvd = [], [], []
    for src in cfg.get("vuln_sources", []):
        if not src.get("enabled", True):
            continue
        params.update(src.get("params", {}))
        try:
            if src["type"] == "cisa_kev":
                catalog = fetch_json(src["url"], timeout=60)
                kev = kev_items(catalog, recent=params.get("kev_recent", 30))
                detail = f"目錄版本 {catalog.get('catalogVersion', MISSING)}，共 {catalog.get('count', MISSING)} 筆，取最近 {len(kev)} 筆"
            elif src["type"] == "nvd":
                end = now_taipei().astimezone(timezone.utc)
                start = end - timedelta(days=params.get("lookback_days", 7))
                fmt = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S.000")
                q = urllib.parse.urlencode({
                    "pubStartDate": fmt(start), "pubEndDate": fmt(end),
                    "cvssV3Severity": "CRITICAL", "resultsPerPage": 200})
                payload = fetch_json(f"{src['url']}?{q}", timeout=60)
                nvd = nvd_items(payload, min_cvss=params.get("min_cvss", 9.0))
                detail = f"近 {params.get('lookback_days', 7)} 天 CVSS≥{params.get('min_cvss', 9.0)}，{len(nvd)} 筆"
            else:
                continue
            status.append({"id": src["id"], "name": src["name"], "status": "ok", "detail": detail})
        except Exception as e:  # 抓取失敗如實標示，不呈現為成功
            status.append({"id": src["id"], "name": src["name"], "status": "failed",
                           "detail": f"{type(e).__name__}: {e}"})
    items = merge(kev, nvd)[: params.get("max_items", 50) + params.get("kev_recent", 30)]
    extra = {"filter_note": "收錄範圍：CISA KEV 最近收錄 + NVD 近 7 天 CVSS≥9.0 之 CVE。CVSS 僅在來源提供時顯示；標「已知遭利用」者為 CISA 確認已被實際攻擊利用，請優先處理。"}
    data = write_data("data/vulns.json", items, status, extra)
    print(f"vulns: {data['count']} items, stale={data['stale']}, "
          f"sources ok={sum(s['status']=='ok' for s in status)}/{len(status)}")
    return 0 if any(s["status"] == "ok" for s in status) else 1


if __name__ == "__main__":
    raise SystemExit(main())
