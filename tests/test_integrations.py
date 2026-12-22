import unittest,tempfile
from pathlib import Path
from unittest.mock import patch
import bridge,file_tasks
class IntegrationTests(unittest.TestCase):
    def test_rank(self):
        c=[{"text":"x"},{"text":"y"}]
        self.assertEqual(file_tasks.rag_rank(c,"q",lambda _: [[1,0],[0,1],[1,0]])[0]["text"],"y")
    def test_invalid_vectors(self):
        with self.assertRaises(ValueError):file_tasks.rag_rank([{"text":"x"}],"q",lambda _: [[1],[float("nan")]])
    def test_scope(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/"ok.txt").write_text("Hello",encoding="utf8");(p/"private.csv").write_text("no")
            self.assertEqual([c["file"] for c in file_tasks.knowledge_chunks(p)],["ok.txt"])
    def test_rag_validate(self):
        self.assertEqual(bridge.validate({"action":"rag_ask","prompt":"hello"}),"rag_ask")
        for obj in [{"action":"rag_ask","prompt":"hello","file":"x"},{"action":"rag_ask","prompt":"x"*501},{"action":"playwright_smoke","prompt":"https://example.com"},{"action":"pad-run"},{"action":"setup-playwright"}]:
            with self.assertRaises(bridge.Fault):bridge.validate(obj)
    def test_demo_mock_ollama(self):
        with patch.object(bridge,"local_json",side_effect=[{"embeddings":[[1,0],[1,0],[0,1]]},{"response":"Ngày 18"}]) as mock:
            result=bridge.rag_task({"action":"rag_demo"})
            self.assertEqual(result["answer"],"Ngày 18")
            self.assertTrue(result["demo"])
            self.assertEqual([c.args[:2] for c in mock.call_args_list],[(11434,"/api/embed"),(11434,"/api/generate")])
    def test_no_url_parameter(self):
        for a in ("rag_demo","integration_status","playwright_smoke"):
            with self.assertRaises(bridge.Fault):bridge.validate({"action":a,"url":"https://example.com"})
