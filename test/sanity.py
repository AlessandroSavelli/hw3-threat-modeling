import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "script"))

from LOADER import load_and_validate, build_reachability
from STRIDE import elicit_stride
from AG import build_attack_graph, analyze_paths_and_risk

class TestThreatModelingSanity(unittest.TestCase):
    def setUp(self):
        self.cfg = load_and_validate()

    def test_loader_rejects_malformed_json(self):
        bad_file = ROOT / "test" / "bad_temp.json"
        bad_file.write_text('{"network": {}}', encoding="utf-8")
        try:
            with self.assertRaises(ValueError):
                load_and_validate(bad_file)
        finally:
            bad_file.unlink(missing_ok=True)

    def test_reachability_shape(self):
        mat = build_reachability(self.cfg)
        self.assertEqual(mat.shape, (28, 28))  # internet + 27 host

    def test_stride_non_empty(self):
        df = elicit_stride(self.cfg)
        self.assertGreater(len(df), 0)

    def test_attack_graph_finds_paths(self):
        ag = build_attack_graph(self.cfg)
        paths, _ = analyze_paths_and_risk(self.cfg, ag)
        self.assertGreater(len(paths), 0)

if __name__ == "__main__":
    unittest.main()