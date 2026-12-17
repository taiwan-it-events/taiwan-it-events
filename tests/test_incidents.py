import json
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data" / "incidents.json"

REQUIRED = ["id", "product", "title_zh", "status", "started_at", "updated_at",
            "taiwan_impact", "summary_zh", "source_url"]
STATUSES = {"進行中", "監控中", "已恢復"}


class TestIncidentsData(unittest.TestCase):
    def test_seed_schema(self):
        data = json.loads(DATA.read_text(encoding="utf-8"))
        self.assertTrue(data["generated_at"])
        ids = [i["id"] for i in data["items"]]
        self.assertEqual(ids, ["MO1594722", "MO1588495", "YG6T-SK8"])
        for item in data["items"]:
            for field in REQUIRED:
                self.assertIn(field, item, item["id"])
            self.assertIn(item["status"], STATUSES)
            self.assertIsInstance(item["taiwan_impact"], bool)
            self.assertTrue(item["source_url"].startswith("https://"))
            self.assertTrue(item["summary_zh"].strip())


@unittest.skipUnless(shutil.which("node"), "需要 node 執行 app.js 渲染邏輯")
class TestIncidentsRendering(unittest.TestCase):
    def render(self, payload):
        script = """
const {renderIncidents}=require(%s);
console.log(renderIncidents(%s));
""" % (json.dumps(str(ROOT / "assets" / "app.js")),
       json.dumps(payload, ensure_ascii=False))
        out = subprocess.run(["node", "-e", script], capture_output=True,
                             text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        return out.stdout

    def test_seed_renders_badges(self):
        data = json.loads(DATA.read_text(encoding="utf-8"))
        html = self.render(data)
        for text in ["MO1594722", "MO1588495", "YG6T-SK8", "進行中", "監控中",
                     "已恢復", "影響台灣", "近期已恢復", "官方狀態頁"]:
            self.assertIn(text, html)
        self.assertNotIn("目前無進行中事件", html)
        # 進行中事件排在已恢復之前
        self.assertLess(html.index("MO1594722"), html.index("YG6T-SK8"))

    def test_empty_state(self):
        html = self.render({"generated_at": "2026-12-17 13:30:00 UTC+08:00",
                            "items": []})
        self.assertIn("目前無進行中事件", html)

    def test_resolved_only_shows_empty_plus_recent(self):
        data = json.loads(DATA.read_text(encoding="utf-8"))
        data["items"] = [i for i in data["items"] if i["status"] == "已恢復"]
        html = self.render(data)
        self.assertIn("目前無進行中事件", html)
        self.assertIn("YG6T-SK8", html)


class TestVendorsPageWiring(unittest.TestCase):
    def test_incidents_section_present(self):
        html = (ROOT / "vendors.html").read_text(encoding="utf-8")
        self.assertIn("服務狀態", html)
        self.assertIn('id="incidents-body"', html)
        self.assertIn("loadIncidents()", html)
        # 服務狀態區塊在供應商清單篩選之前
        self.assertLess(html.index('id="incidents"'), html.index('id="filter"'))


if __name__ == "__main__":
    unittest.main()
