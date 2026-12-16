import json
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG = ROOT / "config" / "watched-products.json"

EXPECTED_NAMES = ["SAP", "Microsoft 365", "Azure", "GCP", "AWS", "VMware",
                  "Omnissa", "Fortinet FortiGate", "Palo Alto Networks",
                  "微軟", "Windows", "Linux", "CISCO", "Radware"]


def load_products():
    return json.loads(CONFIG.read_text(encoding="utf-8"))["products"]


class TestWatchedConfig(unittest.TestCase):
    def test_config_valid_and_complete(self):
        products = load_products()
        self.assertEqual([p["name"] for p in products], EXPECTED_NAMES)
        ids = [p["id"] for p in products]
        self.assertEqual(len(ids), len(set(ids)))  # id 不重複
        for p in products:
            self.assertTrue(p["id"].strip())
            self.assertTrue(p["keywords"], p["name"])
            for k in p["keywords"]:
                self.assertEqual(k, k.lower().strip())  # 關鍵字一律小寫
                self.assertTrue(k)


@unittest.skipUnless(shutil.which("node"), "需要 node 執行 app.js 比對邏輯")
class TestMatchingLogic(unittest.TestCase):
    """直接執行 assets/app.js 的 matchWatched，驗證實際上線邏輯。"""

    def match(self, cases):
        script = """
const {matchWatched}=require(%s);
const products=require(%s).products;
const cases=%s;
console.log(JSON.stringify(cases.map(t=>matchWatched(t,products))));
""" % (json.dumps(str(ROOT / "assets" / "app.js")),
       json.dumps(str(CONFIG)),
       json.dumps(cases, ensure_ascii=False))
        out = subprocess.run(["node", "-e", script], capture_output=True,
                             text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        return json.loads(out.stdout)

    def test_keyword_match_case_insensitive(self):
        results = self.match([
            "Broadcom / VMware vCenter Server",   # 漏洞 affected
            "FORTINET / FortiAnalyzer",           # 大小寫不敏感
            "Microsoft Azure",                    # 供應商 product 欄位
            "Google Cloud (GCP)",
            "VMware（Broadcom）",
            "Palo Alto Networks",
            "SAP",
            "Microsoft 365",
            "AWS",
            "Microsoft Windows Server",
            "Linux kernel",
            "Cisco IOS XE",
            "Radware DefensePro",
            "微軟 Exchange Server",
        ])
        self.assertEqual(results, [["VMware"], ["Fortinet FortiGate"],
                                   ["Azure", "微軟"], ["GCP"], ["VMware"],
                                   ["Palo Alto Networks"], ["SAP"],
                                   ["Microsoft 365", "微軟"], ["AWS"],
                                   ["微軟", "Windows"], ["Linux"],
                                   ["CISCO"], ["Radware"],
                                   ["Microsoft 365", "微軟"]])

    def test_alias_keywords(self):
        results = self.match([
            "PAN-OS GlobalProtect", "Omnissa Horizon", "ESXi host",
            "Exchange Server", "Amazon Web Services",
        ])
        self.assertEqual(results, [["Palo Alto Networks"], ["Omnissa"],
                                   ["VMware"], ["Microsoft 365"], ["AWS"]])

    def test_no_match(self):
        results = self.match(["Danfoss / AK-SM 800A Series", "未提供", "", None])
        self.assertEqual(results, [[], [], [], []])


class TestPagesWiring(unittest.TestCase):
    def test_filter_and_no_manage_page(self):
        for page in ["index.html", "events.html", "vulns.html", "vendors.html"]:
            html = (ROOT / page).read_text(encoding="utf-8")
            self.assertNotIn("manage.html", html, page)
            self.assertNotIn("關注產品維護", html, page)
        self.assertFalse((ROOT / "manage.html").exists())
        self.assertFalse((ROOT / "assets" / "manage.js").exists())
        for page in ["vulns.html", "vendors.html"]:
            html = (ROOT / page).read_text(encoding="utf-8")
            self.assertIn('id="filter"', html, page)
            self.assertIn("watchedBadges(w)", html, page)


if __name__ == "__main__":
    unittest.main()
