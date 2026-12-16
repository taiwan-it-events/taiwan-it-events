import io
import json
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import analyze  # noqa: E402

ITEM = {"id": "CVE-2026-0001", "kind": "CVE（NVD）", "title": "Widget RCE",
        "published": "2026-12-16", "cvss": "9.8", "affected": "Widget 1.0",
        "cause": "CWE-78", "impact": "remote code execution",
        "action": "未提供", "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2026-0001",
        "source_name": "NIST NVD"}

GOOD = {"candidates": [{"content": {"parts": [
    {"text": json.dumps({"summary": "Widget 有遠端程式碼執行漏洞。",
                         "action": "儘速更新至修補版本。"}, ensure_ascii=False)}]}}]}


def fake_opener(payload):
    def opener(req, timeout=60):
        assert req.headers.get("X-goog-api-key") == "test-key"
        return io.BytesIO(json.dumps(payload).encode())
    return opener


class AnalyzeTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "data").mkdir()
        self.data = {"generated_at": "x", "count": 1, "items": [dict(ITEM)]}
        (self.root / "data/vulns.json").write_text(
            json.dumps(self.data, ensure_ascii=False), encoding="utf-8")
        patcher = mock.patch.object(analyze, "ROOT", self.root)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)

    def read(self):
        return json.loads((self.root / "data/vulns.json").read_text(encoding="utf-8"))


class TestAnalyze(AnalyzeTestBase):
    def test_missing_key_skips_gracefully(self):
        cache = {}
        status, budget = analyze.analyze_file(
            "data/vulns.json", cache, "", 40, sleep=lambda s: None)
        self.assertEqual(status["status"], "skipped_no_key")
        self.assertEqual(budget, 40)
        self.assertNotIn("ai_summary", self.read()["items"][0])

    def test_api_success_and_cache_hit_skip(self):
        cache = {}
        status, budget = analyze.analyze_file(
            "data/vulns.json", cache, "test-key", 40,
            opener=fake_opener(GOOD), sleep=lambda s: None)
        self.assertEqual(status["status"], "ok")
        self.assertEqual(status["called"], 1)
        item = self.read()["items"][0]
        self.assertIn("遠端程式碼執行", item["ai_summary"])
        self.assertEqual(item["ai_model"], analyze.MODEL)
        # 第二輪：來源未變 → 快取命中，不呼叫 API（opener 若被呼叫就爆）
        def boom(req, timeout=60):
            raise AssertionError("不應呼叫 API")
        status2, _ = analyze.analyze_file(
            "data/vulns.json", cache, "test-key", 40,
            opener=boom, sleep=lambda s: None)
        self.assertEqual(status2["cached"], 1)
        self.assertEqual(status2["called"], 0)

    def test_api_failure_keeps_old_analysis(self):
        cache = {analyze.cache_key(ITEM): {
            "summary": "舊摘要", "action": "舊行動",
            "model": "m", "generated_at": "2026-12-16 00:00:00 CST"}}
        # 來源文字改變 → 快取未命中 → API 失敗 → 不覆蓋、狀態 failed
        changed = dict(ITEM, impact="different impact")
        data = {"count": 1, "items": [changed]}
        (self.root / "data/vulns.json").write_text(
            json.dumps(data, ensure_ascii=False), encoding="utf-8")

        def fail(req, timeout=60):
            raise urllib.error.HTTPError(req.full_url, 500, "err", {}, None)
        status, _ = analyze.analyze_file(
            "data/vulns.json", cache, "test-key", 40,
            opener=fail, sleep=lambda s: None)
        self.assertEqual(status["status"], "failed")
        self.assertEqual(status["failed"], 1)
        self.assertNotIn("ai_summary", self.read()["items"][0])
        self.assertEqual(len(cache), 1)  # 舊快取保留

    def test_rate_limit_stops_and_partial(self):
        items = [dict(ITEM, id=f"CVE-2026-000{i}") for i in range(3)]
        (self.root / "data/vulns.json").write_text(
            json.dumps({"count": 3, "items": items}, ensure_ascii=False),
            encoding="utf-8")
        calls = []

        def opener(req, timeout=60):
            calls.append(1)
            if len(calls) == 1:
                return io.BytesIO(json.dumps(GOOD).encode())
            raise urllib.error.HTTPError(req.full_url, 429, "slow down", {}, None)
        status, _ = analyze.analyze_file(
            "data/vulns.json", {}, "test-key", 40,
            opener=opener, sleep=lambda s: None)
        self.assertEqual(status["status"], "partial")
        self.assertEqual(status["called"], 1)
        self.assertEqual(len(calls), 2)  # 429 後停止，不再呼叫第 3 筆

    def test_prompt_and_parse(self):
        prompt = analyze.build_prompt(ITEM)
        self.assertIn("只能根據這些欄位", prompt)
        self.assertIn("CVE-2026-0001", prompt)
        # 白話說明四要素與具體行動/缺修補版本時的固定說法
        for phrase in ("白話", "這是什麼漏洞", "影響誰", "攻擊者能做什麼",
                       "已被實際攻擊利用", "來源未提供修補版本，請查原廠公告"):
            self.assertIn(phrase, prompt)
        self.assertEqual(analyze.parse_response(GOOD)["action"], "儘速更新至修補版本。")
        self.assertIsNone(analyze.parse_response({"candidates": []}))
        self.assertIsNone(analyze.parse_response(
            {"candidates": [{"content": {"parts": [{"text": "不是 JSON"}]}}]}))

    def test_prompt_version_invalidates_vulns_cache_only(self):
        # 舊版（vulns prompt v1）快取鍵在現行 v2 下不命中 → 重新呼叫 API 重產
        with mock.patch.dict(analyze.PROMPT_VERSIONS, {"vulns": 1}):
            old_key = analyze.cache_key(ITEM, "vulns")
        self.assertNotEqual(old_key, analyze.cache_key(ITEM, "vulns"))
        cache = {old_key: {"summary": "舊版摘要", "action": "舊行動",
                           "model": "m", "generated_at": "2026-12-16 00:00:00 CST"}}
        status, _ = analyze.analyze_file(
            "data/vulns.json", cache, "test-key", 40,
            opener=fake_opener(GOOD), sleep=lambda s: None)
        self.assertEqual(status["called"], 1)
        self.assertEqual(status["cached"], 0)
        self.assertIn("遠端程式碼執行", self.read()["items"][0]["ai_summary"])
        # vendors 版本未變：同項目在 vendors 區塊的鍵不因 vulns 改版而變
        self.assertEqual(analyze.PROMPT_VERSIONS["vendors"], 1)
        self.assertNotEqual(analyze.cache_key(ITEM, "vendors"),
                            analyze.cache_key(ITEM, "vulns"))


if __name__ == "__main__":
    unittest.main()
