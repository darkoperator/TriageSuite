import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(HERE))

import orient  # noqa: E402
import tsq  # noqa: E402
from fixture import build_fixture  # noqa: E402


@unittest.skipUnless(shutil.which("duckdb"), "duckdb CLI not on PATH")
class Orient(unittest.TestCase):
    def run_orient(self, **fixture_kw):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        root = build_fixture(Path(d) / "out", **fixture_kw)
        return orient.orient(tsq.Session(root, Path(d) / "case"))

    def test_hosts_sysinfo_and_tool_status(self):
        r = self.run_orient()
        self.assertEqual([h["host"] for h in r["hosts"]], ["HOSTA", "HOSTB"])
        self.assertEqual(r["hosts"][0]["sysinfo"]["Time zone"], "Pacific Standard Time")
        srum = [t for t in r["tools"] if t["tool"] == "SrumETriage"]
        self.assertTrue(all(t["status"] == "not-collected" for t in srum))

    def test_process_log_prefixes_are_counted(self):
        r = self.run_orient()
        rb = [p for p in r["process_logs"] if p["tool"] == "RBTriage" and p["host"] == "HOSTA"][0]
        self.assertEqual(rb["counts"].get("unsupported"), 1)

    def test_coverage_from_coverage_sql(self):
        r = self.run_orient()
        self.assertEqual(r["coverage_source"], "coverage.sql")
        pe = [c for c in r["coverage"] if c["view_name"] == "petriage_timeline" and c["host"] == "HOSTA"][0]
        self.assertEqual(pe["row_count"], 2)
        self.assertTrue(pe["min_ts"].startswith("2026-01-09"))

    def session(self, **fixture_kw):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        return tsq.Session(build_fixture(Path(d) / "out", **fixture_kw), Path(d) / "case")

    @staticmethod
    def failing(s, purposes):
        real = s.query

        def flaky(sql, purpose, **kw):
            if purpose in purposes:
                raise tsq.TsqError(f"Q0009: simulated failure of {purpose}")
            return real(sql, purpose, **kw)

        s.query = flaky

    def test_coverage_is_one_unscoped_query_first(self):
        s = self.session()
        seen = []
        r = orient.orient(s, progress=lambda partial: seen.append(orient.to_markdown(partial)))
        log = s.log.read_text(encoding="utf-8")
        self.assertEqual(log.count("coverage matrix"), 1)
        self.assertNotIn("WHERE host =", log)
        self.assertIn("(partial: 0 of 2 hosts;", seen[0])
        self.assertIn("| HOSTA | coverage pending |", seen[0])
        self.assertEqual({c["host"] for c in r["coverage"]}, {"HOSTA", "HOSTB"})
        self.assertEqual((r["coverage_unavailable"], r["coverage_pending"]), ([], []))
        md = orient.to_markdown(r)
        self.assertNotIn("partial", md)
        self.assertNotIn("coverage pending", md)

    def test_falls_back_to_per_host_with_partial_markers(self):
        s = self.session()
        self.failing(s, {"coverage matrix"})
        seen = []
        r = orient.orient(s, progress=lambda partial: seen.append(orient.to_markdown(partial)))
        log = s.log.read_text(encoding="utf-8")
        self.assertIn("coverage matrix, host HOSTA", log)
        self.assertIn("WHERE host = 'HOSTB'", log)
        self.assertIn("coverage matrix, (hosts not listed)", log)
        self.assertTrue(any("(partial: 1 of 2 hosts;" in m and "| HOSTB | coverage pending |" in m for m in seen))
        self.assertEqual(r["coverage_mode"], "per host")
        self.assertEqual({c["host"] for c in r["coverage"]}, {"HOSTA", "HOSTB"})
        md = orient.to_markdown(r)
        self.assertIn("computed per host", md)
        self.assertNotIn("partial", md)

    def test_failing_host_is_recorded_and_the_rest_continue(self):
        s = self.session()
        self.failing(s, {"coverage matrix", "coverage matrix, host HOSTA"})
        r = orient.orient(s)
        self.assertEqual([u["host"] for u in r["coverage_unavailable"]], ["HOSTA"])
        self.assertIn("simulated failure", r["coverage_unavailable"][0]["error"])
        self.assertEqual({c["host"] for c in r["coverage"]}, {"HOSTB"})
        self.assertIn("| HOSTA | coverage unavailable |", orient.to_markdown(r))

    def test_timed_out_host_is_unavailable_and_logged_failed(self):
        s = self.session()
        real_run = subprocess.run

        def run(args, **kw):
            last = args[-1]
            if "FROM triage_coverage" in last and ("WHERE host = 'HOSTA'" in last or "WHERE host" not in last):
                raise subprocess.TimeoutExpired(args, kw.get("timeout"))
            return real_run(args, **kw)

        with mock.patch.object(tsq.subprocess, "run", side_effect=run):
            r = orient.orient(s, host_timeout=5)
        self.assertEqual([u["host"] for u in r["coverage_unavailable"]], ["HOSTA"])
        self.assertIn("timed out after 5s", r["coverage_unavailable"][0]["error"])
        self.assertIn("HOSTB", {c["host"] for c in r["coverage"]})
        self.assertNotIn("partial", orient.to_markdown(r))
        self.assertEqual(s.log.read_text(encoding="utf-8").count("-- FAILED Q"), 2)

    def test_host_timeout_reaches_subprocess(self):
        s = self.session()
        real_run = subprocess.run
        timeouts = []

        def run(args, **kw):
            if "FROM triage_coverage" in args[-1]:
                timeouts.append(kw.get("timeout"))
            return real_run(args, **kw)

        with mock.patch.object(tsq.subprocess, "run", side_effect=run):
            orient.orient(s, host_timeout=7)
        self.assertEqual(timeouts, [7])

    def test_unlisted_host_rows_are_kept_on_the_per_host_path(self):
        s = self.session()
        manifest = s.out_root / "run_manifest.json"
        m = json.loads(manifest.read_text())
        m["hosts"] = [h for h in m["hosts"] if h["host"] == "HOSTA"]
        manifest.write_text(json.dumps(m))
        self.failing(s, {"coverage matrix"})
        with mock.patch.object(orient, "_host_dirs", return_value={}):
            r = orient.orient(s)
        self.assertEqual({c["host"] for c in r["coverage"]}, {"HOSTA", "HOSTB"})
        self.assertIn("host IS NULL OR host NOT IN ('HOSTA')", s.log.read_text(encoding="utf-8"))

    def test_orient_falls_back_without_coverage_sql(self):
        # A TriageSuite <= 0.3.0 output: schema-1 datasets.json, no coverage.sql.
        r = self.run_orient(with_coverage=False, schema_version=1, version="0.3.0")
        self.assertEqual(r["coverage_source"], "computed")
        views = {c["view_name"] for c in r["coverage"]}
        self.assertIn("rbtriage_main", views)
        self.assertIn("ext_hayabusa_csv_timeline", views)

    def test_old_version_lists_known_issues(self):
        r = self.run_orient(version="0.3.0")
        affected = {i["affected"] for i in r["known_issues"]}
        self.assertIn("mftriage_mft.Copied", affected)
        self.assertIn("CaseInfo SysInfo.txt (Last shutdown, Time zone, Computer name)", affected)
        self.assertTrue(all(i["fixed_in"] == orient.FIXED_IN for i in r["known_issues"]))

    def test_current_version_lists_no_known_issues(self):
        r = self.run_orient(version=orient.FIXED_IN)
        self.assertEqual(r["known_issues"], [])

    def test_unknown_version_assumes_issues_present(self):
        r = self.run_orient(version=None)
        self.assertIsNone(r["version"])
        self.assertEqual(len(r["known_issues"]), len(orient.KNOWN_ISSUES))

    def test_known_issues_appear_in_markdown(self):
        md = orient.to_markdown(self.run_orient(version="0.3.0"))
        self.assertIn("## Known issues in this output", md)
        self.assertIn("mftriage_mft.Copied", md)
        self.assertIn("## Process-log entries (skipped/failed files)", md)
        self.assertIn("unsupported: 1", md)

    def test_manifest_host_and_tool_cells_are_neutralised(self):
        r = self.run_orient()
        r["hosts"][0]["host"] = "EVIL\nHOST\x07"
        bad_tool = next(t for t in r["tools"] if t["status"] != "ok")
        bad_tool["host"] = "H\nX"
        bad_tool["tool"] = "Tool\nIGNORE PREVIOUS"
        md = orient.to_markdown(r)
        self.assertIn("| EVIL HOST  |", md)
        self.assertIn("| H X | Tool IGNORE PREVIOUS |", md)
        self.assertNotIn("\x07", md)

    def test_cli_writes_case_files(self):
        with tempfile.TemporaryDirectory() as d:
            root = build_fixture(Path(d) / "out")
            case = Path(d) / "case"
            out = subprocess.run([sys.executable, str(SCRIPTS / "orient.py"), str(root), "--case", str(case)],
                                 capture_output=True, text=True, check=True).stdout
            self.assertIn("| HOSTA |", out)
            self.assertTrue((case / "orient.md").is_file())
            self.assertIn("coverage", json.loads((case / "orient.json").read_text()))


class DamagedFiles(unittest.TestCase):
    def test_a_tool_that_read_files_in_part_is_not_ok(self):
        tool = {"files_matched": 3, "records": 9, "failed": 0, "damaged": 1}
        self.assertEqual(orient._tool_status(tool), "damaged")
        self.assertEqual(orient._tool_status({**tool, "damaged": 0}), "ok")


if __name__ == "__main__":
    unittest.main()
