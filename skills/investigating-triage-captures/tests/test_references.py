import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path
import sys

SKILL = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SKILL / "scripts"))
import tsq  # noqa: E402

REPO = SKILL.parent.parent
# The markers themselves are lab data, so they live outside skills/ (which is published),
# under private/docs/superpowers/evals/ (not published): one regex fragment per line.
DEFAULT_MARKERS = REPO / "private" / "docs" / "superpowers" / "evals" / "investigating-triage-captures" / "lab-markers.txt"


def lab_markers():
    path = Path(os.environ.get("TRIAGE_LAB_MARKERS_FILE") or DEFAULT_MARKERS)
    if not path.is_file():
        return None
    parts = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines()
             if ln.strip() and not ln.lstrip().startswith("#")]
    return re.compile("|".join(parts), re.I) if parts else None


class References(unittest.TestCase):
    def test_no_lab_data_anywhere_in_the_skill(self):
        markers = lab_markers()
        if markers is None:
            self.skipTest("no lab-markers file (set TRIAGE_LAB_MARKERS_FILE)")
        # Everything under skills/, tests included: the whole tree is published.
        for p in SKILL.parent.rglob("*"):
            if p.is_file() and "__pycache__" not in p.parts:
                text = p.read_text(encoding="utf-8", errors="replace")
                self.assertIsNone(markers.search(text), f"lab data in {p}")

    def test_behavior_map_uses_host_placeholder(self):
        text = (SKILL / "references" / "behavior-map.md").read_text(encoding="utf-8")
        for sql in re.findall(r"```sql\n(.*?)```", text, re.S):
            with self.subTest(sql=sql[:80]):
                self.assertIn("{host}", sql)
                self.assertNotIn("_triage_host", sql)

    def test_behavior_map_has_sql(self):
        text = (SKILL / "references" / "behavior-map.md").read_text(encoding="utf-8")
        self.assertGreaterEqual(len(re.findall(r"```sql\n(.*?)```", text, re.S)), 8)

    @unittest.skipUnless(os.environ.get("TRIAGE_REFERENCE_OUT") and shutil.which("duckdb"),
                         "set TRIAGE_REFERENCE_OUT to a real TriageSuite output root")
    def test_every_behavior_map_query_binds(self):
        text = (SKILL / "references" / "behavior-map.md").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as case:
            s = tsq.Session(os.environ["TRIAGE_REFERENCE_OUT"], case)
            for template in re.findall(r"```sql\n(.*?)```", text, re.S):
                sql = tsq.fill_template(template, s.datasets(), term="x", start="2026-01-01", end="2026-01-02")
                with self.subTest(sql=sql[:80]):
                    s.query(sql, "bind check", max_rows=1)


if __name__ == "__main__":
    unittest.main()
