import tempfile,unittest,json
from pathlib import Path
from src.toolkit import manifest,verify,match,auth_alerts,read_events
class ToolkitTests(unittest.TestCase):
    def test_drift(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/"a").write_text("one");(root/"b").write_text("two")
            base=manifest(root);(root/"a").write_text("changed");(root/"b").unlink();(root/"c").write_text("new")
            self.assertEqual(verify(root,base),{"added":["c"],"removed":["b"],"changed":["a"]})
    def test_ioc(self):
        rows=read_events(Path("fixtures/events.jsonl"))
        result=match(rows,json.loads(Path("fixtures/indicators.json").read_text()))
        self.assertEqual(len(result),4)
        self.assertEqual(result[-1]["indicator"],"example.invalid")
    def test_auth(self):
        rows=read_events(Path("fixtures/events.jsonl"))
        self.assertEqual(auth_alerts(rows,3)[0]["failures"],3)
        self.assertEqual(auth_alerts(rows,4),[])
    def test_invalid_ip(self):
        with self.assertRaises(ValueError):match([],{"ip":["invalid"]})
    def test_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/"a").write_text("safe");(p/"link").symlink_to(p/"a")
            with self.assertRaises(ValueError):manifest(p)
