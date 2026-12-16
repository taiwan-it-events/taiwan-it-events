import sys
import unittest
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
from common import TAIPEI, dedupe, field, parse_date  # noqa: E402
from fetch_events import process_events  # noqa: E402
from fetch_vendors import parse_rss  # noqa: E402
from fetch_vulns import kev_items, merge, nvd_items, severity_label  # noqa: E402


class TestDates(unittest.TestCase):
    def test_formats(self):
        self.assertEqual(parse_date("2026-12-22 14:00–17:00").date().isoformat(), "2026-12-22")
        self.assertEqual(parse_date("2027-01-06").date().isoformat(), "2027-01-06")
        self.assertIsNotNone(parse_date("Wed, 16 Dec 2026 07:53:33 -0800"))
        self.assertIsNotNone(parse_date("2026-12-16T10:00:00Z"))
        self.assertIsNone(parse_date("未載明"))
        self.assertIsNone(parse_date(None))


class TestEvents(unittest.TestCase):
    def test_expired_dedupe_invalid(self):
        today = datetime(2026, 12, 17, tzinfo=TAIPEI)
        raw = [
            {"name": "A 研討會", "date": "2026-12-20", "category": "雲端"},
            {"name": "A 研討會", "date": "2026-12-20", "category": "雲端"},  # 重複
            {"name": "過期活動", "date": "2026-12-01"},
            {"name": "", "date": "2026-12-20"},  # 無效
            {"name": "日期不明", "date": "未載明"},  # 無法核實
            {"name": "B 工作坊", "date": "2027-01-10 09:00–12:00"},
        ]
        items, dropped = process_events(raw, today=today)
        self.assertEqual([i["name"] for i in items], ["A 研討會", "B 工作坊"])
        self.assertEqual(len(dropped), 3)
        self.assertEqual(items[0]["location"], "未提供")  # 缺漏欄位標示
        self.assertIsNone(items[0]["link"])


class TestVulns(unittest.TestCase):
    KEV = {"vulnerabilities": [{
        "cveID": "CVE-2026-0001", "vendorProject": "Example", "product": "Widget",
        "vulnerabilityName": "Example Widget RCE", "dateAdded": "2026-12-15",
        "shortDescription": "desc", "requiredAction": "Apply updates.",
        "dueDate": "2027-01-05", "knownRansomwareCampaignUse": "Unknown",
        "cwes": ["CWE-78"]}]}
    NVD = {"vulnerabilities": [{"cve": {
        "id": "CVE-2026-0001", "published": "2026-12-14T00:00:00.000",
        "descriptions": [{"lang": "en", "value": "desc"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "version": "3.1",
                                                     "baseSeverity": "CRITICAL"}}]},
        "weaknesses": [{"description": [{"value": "CWE-78"}]}],
        "configurations": [{"nodes": [{"cpeMatch": [
            {"criteria": "cpe:2.3:a:example:widget:1.0:*:*:*:*:*:*:*"}]}]}],
        "references": [{"url": "https://example.com/advisory"}]}},
        {"cve": {"id": "CVE-2026-0002", "published": "2026-12-14T00:00:00.000",
                 "descriptions": [{"lang": "en", "value": "low"}],
                 "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 5.0, "version": "3.1",
                                                              "baseSeverity": "MEDIUM"}}]}}}]}

    def test_kev_no_fabricated_cvss(self):
        items = kev_items(self.KEV)
        self.assertEqual(items[0]["cvss"], "未提供")

    def test_nvd_filter_and_merge(self):
        nvd = nvd_items(self.NVD, min_cvss=9.0)
        self.assertEqual(len(nvd), 1)  # CVSS 5.0 被過濾
        merged = merge(kev_items(self.KEV), nvd)
        self.assertEqual(len(merged), 1)  # 同 CVE 合併不重複
        self.assertIn("9.8", merged[0]["cvss"])  # CVSS 由 NVD 補上
        self.assertIn("KEV", merged[0]["kind"])
        self.assertEqual(merged[0]["cvss_score"], 9.8)  # 合併補上分數
        self.assertEqual(merged[0]["severity"], "重大")  # 與白話嚴重程度

    def test_severity_label_mapping(self):
        self.assertEqual(severity_label(10.0), "重大")
        self.assertEqual(severity_label(9.0), "重大")
        self.assertEqual(severity_label(8.9), "高")
        self.assertEqual(severity_label(7.0), "高")
        self.assertEqual(severity_label(6.9), "中")
        self.assertEqual(severity_label(4.0), "中")
        self.assertEqual(severity_label(3.9), "低")
        self.assertEqual(severity_label(0.1), "低")
        self.assertEqual(severity_label(0), "無")
        self.assertIsNone(severity_label(None))  # 無分數不顯示、不臆測


class TestVendors(unittest.TestCase):
    def test_rss_parse(self):
        raw = b"""<?xml version="1.0"?><rss version="2.0"><channel>
        <item><title>T1</title><link>https://example.com/1</link>
        <pubDate>Wed, 16 Dec 2026 10:00:00 GMT</pubDate><description>d</description></item>
        </channel></rss>"""
        items = parse_rss(raw)
        self.assertEqual(items[0]["title"], "T1")

    def test_dedupe_and_missing(self):
        self.assertEqual(len(dedupe([{"a": 1}, {"a": 1}], lambda x: x["a"])), 1)
        self.assertEqual(field(None), "未提供")
        self.assertEqual(field(""), "未提供")


if __name__ == "__main__":
    unittest.main()


class TestNoBoilerplateOrEnglishDesc(unittest.TestCase):
    """2026-12-17：頁面不呈現英文敘述與通用套話（影響/行動模板句）。"""
    BOILERPLATE = ["確認本公司是否使用受影響服務", "評估是否影響現有架構",
                   "依來源連結之廠商公告", "來源未說明對本公司環境的影響",
                   "盤點是否使用受影響產品"]
    ROOT = Path(__file__).resolve().parent.parent

    def test_fetch_output_has_no_boilerplate_fields(self):
        kev = kev_items(TestVulns.KEV)[0]
        nvd = nvd_items(TestVulns.NVD, min_cvss=9.0)[0]
        for item in (kev, nvd):
            for k in ("title", "impact", "action"):
                self.assertNotIn(k, item)
        self.assertEqual(kev["ransomware"], "未提供")  # Unknown 不顯示英文

    def test_data_and_rendering_have_no_boilerplate(self):
        import json
        for rel in ("data/vulns.json", "data/vendors.json"):
            text = (self.ROOT / rel).read_text(encoding="utf-8")
            data = json.loads(text)
            for phrase in self.BOILERPLATE:
                self.assertNotIn(phrase, text, f"{rel} 含套話：{phrase}")
            for item in data["items"]:
                for k in ("impact", "summary"):
                    self.assertNotIn(k, item, f"{rel} 仍有英文敘述欄位 {k}")
        for rel in ("vulns.html", "vendors.html"):
            text = (self.ROOT / rel).read_text(encoding="utf-8")
            for phrase in self.BOILERPLATE + ["IT 主管應關注", "可能影響",
                                              "影響範圍", "建議處置", "Gemini"]:
                self.assertNotIn(phrase, text, f"{rel} 含套話/舊標籤：{phrase}")
        app = (self.ROOT / "assets/app.js").read_text(encoding="utf-8")
        self.assertNotIn("僅依來源文字", app)
        self.assertNotIn("manage.html", app)
        self.assertNotIn("Gemini", app)
