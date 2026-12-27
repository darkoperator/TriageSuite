import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
sys.path.insert(0, str(HERE))

import find_columns  # noqa: E402
from fixture import build_fixture  # noqa: E402


class FindColumns(unittest.TestCase):
    def test_regex_and_type_filter(self):
        with tempfile.TemporaryDirectory() as d:
            root = build_fixture(Path(d) / "out")
            hits = find_columns.find(root, r"(?i)time", None)
            self.assertIn(("petriage_timeline", "RunTime", "TIMESTAMP"),
                          {(h["view"], h["column"], h["sql_type"]) for h in hits})
            self.assertIn(("ext_hayabusa_csv_timeline", "Timestamp", "VARCHAR"),
                          {(h["view"], h["column"], h["sql_type"]) for h in hits})
            ts = find_columns.find(root, r".*", "TIMESTAMP")
            self.assertTrue(all(h["sql_type"] == "TIMESTAMP" for h in ts))
            self.assertEqual({h["column"] for h in ts}, {"DeletedOn", "RunTime"})


if __name__ == "__main__":
    unittest.main()
