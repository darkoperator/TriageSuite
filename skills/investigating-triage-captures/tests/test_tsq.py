import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
sys.path.insert(0, str(HERE))

import tsq  # noqa: E402
from fixture import build_fixture  # noqa: E402

HAVE_DUCKDB = shutil.which("duckdb") is not None


class TsqPure(unittest.TestCase):
    def test_safe_cell_neutralises_control_and_length(self):
        out = tsq.safe_cell("a\nb\x07c" + "x" * 500, max_len=20)
        self.assertNotIn("\n", out)
        self.assertNotIn("\x07", out)
        self.assertTrue(out.startswith("a b c"))
        self.assertIn("[+", out)
        self.assertLessEqual(len(out), 40)

    def test_safe_cell_strips_unicode_format_characters(self):
        hidden = "a​b‮c⁦d﻿e"
        out = tsq.safe_cell(hidden)
        for ch in "​‮⁦﻿":
            self.assertNotIn(ch, out)
        self.assertEqual(out, "abcde")

    def test_session_reads_every_generated_view_file_in_load_order(self):
        with tempfile.TemporaryDirectory() as d:
            root = build_fixture(Path(d) / "out")
            for name in ("events.sql", "timeline.sql", "stacks.sql"):
                (root / "duckdb" / name).write_text("SELECT 1;\n", encoding="utf-8")
            s = tsq.Session(root, Path(d) / "case", duckdb_bin="duckdb")
            self.assertEqual(
                s._reads,
                ["views.sql", "stacks.sql", "coverage.sql", "events.sql", "timeline.sql"])

    def test_quoting(self):
        self.assertEqual(tsq.quote_literal("o'brien"), "'o''brien'")
        self.assertEqual(tsq.quote_ident('a"b'), '"a""b"')

    def test_find_out_root_walks_up(self):
        with tempfile.TemporaryDirectory() as d:
            root = build_fixture(Path(d) / "out")
            deep = root / "Processed-HOSTA-2026-01-01T000000Z" / "FileSystem"
            self.assertEqual(tsq.find_out_root(deep), root.resolve())
            with self.assertRaises(tsq.TsqError):
                tsq.find_out_root(Path(d))

    def test_host_column_comes_from_datasets_json(self):
        with tempfile.TemporaryDirectory() as d:
            root = build_fixture(Path(d) / "out", host_column="_triage_host_1")
            ds = tsq.included_datasets(root)
            self.assertTrue(ds)
            self.assertTrue(all(tsq.host_column(x) == "_triage_host_1" for x in ds))

    def test_fill_template_uses_suffixed_host_column(self):
        with tempfile.TemporaryDirectory() as d:
            root = build_fixture(Path(d) / "out", host_column="_triage_host_1")
            sql = tsq.fill_template(
                "SELECT {host}, FileName FROM rbtriage_main WHERE strpos(lower(FileName), '{term}') > 0",
                tsq.included_datasets(root), term="o'brien")
            self.assertIn('"_triage_host_1"', sql)
            self.assertIn("'o''brien'", sql)
            self.assertNotIn("{", sql)

    def test_fill_template_rejects_missing_values(self):
        with self.assertRaises(tsq.TsqError):
            tsq.fill_template("SELECT 1 FROM rbtriage_main WHERE x = '{term}'", [])

    def test_case_dir_inside_out_root_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root = build_fixture(Path(d) / "out")
            with self.assertRaises(tsq.TsqError):
                tsq.Session(root, root / "case")

    def test_duckdb_warning_before_json_is_tolerated(self):
        with tempfile.TemporaryDirectory() as d:
            s = tsq.Session(build_fixture(Path(d) / "out"), Path(d) / "case", duckdb_bin="duckdb")
            warning = ("\x1b[90mWARNING:\n\x1b[00m\x1b[90mDeprecated lambda arrow (->) "
                       "detected\x1b[00m\n")
            completed = subprocess.CompletedProcess(
                args=["duckdb"], returncode=0, stdout=warning + '[{"n":1}]\n', stderr="")
            with mock.patch("tsq.subprocess.run", return_value=completed):
                qid, rows = s.query("SELECT 1 AS n", "warning before json")
            self.assertEqual(rows, [{"n": 1}])
            log = s.log.read_text(encoding="utf-8")
            self.assertIn("-- duckdb warning:", log)
            self.assertIn("Deprecated lambda arrow", log)

    def test_duckdb_non_json_stdout_raises(self):
        with tempfile.TemporaryDirectory() as d:
            s = tsq.Session(build_fixture(Path(d) / "out"), Path(d) / "case", duckdb_bin="duckdb")
            completed = subprocess.CompletedProcess(
                args=["duckdb"], returncode=0, stdout="garbage", stderr="")
            with mock.patch("tsq.subprocess.run", return_value=completed):
                with self.assertRaises(tsq.TsqError):
                    s.query("SELECT 1 AS n", "no json")

    def test_timeout_reaches_subprocess_and_is_logged_failed(self):
        with tempfile.TemporaryDirectory() as d:
            s = tsq.Session(build_fixture(Path(d) / "out"), Path(d) / "case", duckdb_bin="duckdb")
            with mock.patch.object(tsq.subprocess, "run",
                                   side_effect=subprocess.TimeoutExpired(["duckdb"], 3)) as run:
                with self.assertRaisesRegex(tsq.TsqError, r"^Q0001: timed out after 3s$"):
                    s.query("SELECT 1 AS n", "slow", timeout=3)
            self.assertEqual(run.call_args.kwargs["timeout"], 3)
            self.assertIn("-- FAILED Q0001 ", s.log.read_text(encoding="utf-8"))

    def _mock_session(self, d):
        return tsq.Session(build_fixture(Path(d) / "out"), Path(d) / "case", duckdb_bin="duckdb")

    def test_temp_directory_is_set_in_case_dir_before_reads(self):
        with tempfile.TemporaryDirectory() as d:
            s = self._mock_session(d)
            ok = subprocess.CompletedProcess(["duckdb"], 0, stdout='[{"n": 1}]\n', stderr="")
            with mock.patch("tsq.subprocess.run", return_value=ok) as run:
                s.query("SELECT 1 AS n", "temp dir")
            args = run.call_args.args[0]
            expected = "SET temp_directory=" + tsq.quote_literal(str(s.case_dir / ".duckdb_tmp"))
            self.assertIn(expected, args)
            first_read = next(i for i, a in enumerate(args) if a.startswith(".read "))
            self.assertLess(args.index(expected), first_read)
            self.assertEqual(args[args.index(expected) - 1], "-c")

    def test_copy_export_attach_are_rejected(self):
        bad = [
            "COPY rbtriage_main TO '/tmp/x.csv'",
            "  copy (SELECT 1) TO 'x.csv'",
            "EXPORT DATABASE '/tmp/x'",
            "attach 'x.db' AS y",
            "SELECT 1; COPY (SELECT 1) TO 'x.csv'",
            "SELECT 1;\n  Attach 'x.db'",
            "/* note */ COPY t TO 'x'",
            "-- note\nEXPORT DATABASE 'x'",
        ]
        with tempfile.TemporaryDirectory() as d:
            s = self._mock_session(d)
            with mock.patch("tsq.subprocess.run") as run:
                for sql in bad:
                    with self.subTest(sql=sql):
                        with self.assertRaisesRegex(tsq.TsqError, "read-only"):
                            s.query(sql, "write attempt", max_rows=None)
            run.assert_not_called()

    def test_select_mentioning_copy_words_in_literals_is_allowed(self):
        ok = subprocess.CompletedProcess(["duckdb"], 0, stdout='[{"n": 1}]\n', stderr="")
        with tempfile.TemporaryDirectory() as d:
            s = self._mock_session(d)
            with mock.patch("tsq.subprocess.run", return_value=ok) as run:
                for sql in ["SELECT 'copied' AS n", "SELECT * FROM t WHERE x LIKE '%copy of%' AND y = 'attach export'",
                            "SELECT copy_count, exported_at FROM t"]:
                    with self.subTest(sql=sql):
                        s.query(sql, "benign")
            self.assertEqual(run.call_count, 3)

    def test_no_json_output_is_logged_failed(self):
        with tempfile.TemporaryDirectory() as d:
            s = self._mock_session(d)
            done = subprocess.CompletedProcess(["duckdb"], 0, stdout="garbage", stderr="")
            with mock.patch("tsq.subprocess.run", return_value=done):
                with self.assertRaisesRegex(tsq.TsqError, "^Q0001: "):
                    s.query("SELECT 1 AS n", "no json")
            self.assertIn("-- FAILED Q0001 ", s.log.read_text(encoding="utf-8"))

    def test_malformed_json_is_logged_failed_and_raises_tsqerror(self):
        with tempfile.TemporaryDirectory() as d:
            s = self._mock_session(d)
            done = subprocess.CompletedProcess(["duckdb"], 0, stdout='[{"n": 1,,\n', stderr="")
            with mock.patch("tsq.subprocess.run", return_value=done):
                with self.assertRaisesRegex(tsq.TsqError, "^Q0001: "):
                    s.query("SELECT 1 AS n", "bad json")
            self.assertIn("-- FAILED Q0001 ", s.log.read_text(encoding="utf-8"))

    def test_fill_template_lowercases_term_only(self):
        sql = tsq.fill_template("SELECT 1 FROM t WHERE strpos(lower(x), '{term}') > 0 AND a = '{start}'",
                                [], term="Rubeus", start="2026-01-01T00:00:00Z")
        self.assertIn("'rubeus'", sql)
        self.assertIn("'2026-01-01T00:00:00Z'", sql)

    def test_two_sessions_on_one_case_never_share_an_id(self):
        import re
        import threading
        import time

        def slow_run(*args, **kwargs):
            time.sleep(0.002)
            return subprocess.CompletedProcess(args[0], 0, stdout='[{"n": 1}]\n', stderr="")

        with tempfile.TemporaryDirectory() as d:
            root = build_fixture(Path(d) / "out")
            sessions = [tsq.Session(root, Path(d) / "case", duckdb_bin="duckdb") for _ in range(2)]
            ids, errors = [], []

            def worker(s, tag):
                try:
                    for i in range(25):
                        qid, _ = s.query("SELECT 1 AS n", f"{tag} {i}")
                        ids.append(qid)
                except Exception as e:  # pragma: no cover - surfaced by the assertion below
                    errors.append(e)

            with mock.patch.object(tsq.subprocess, "run", side_effect=slow_run):
                threads = [threading.Thread(target=worker, args=(s, f"s{k}")) for k, s in enumerate(sessions)]
                for th in threads:
                    th.start()
                for th in threads:
                    th.join()
            self.assertEqual(errors, [])
            self.assertEqual(len(ids), 50)
            self.assertEqual(len(set(ids)), 50, "duplicate query ids")
            logged = re.findall(r"^-- (Q\d{4}) ", sessions[0].log.read_text(encoding="utf-8"), re.M)
            self.assertEqual(sorted(logged), sorted(ids))
            self.assertEqual(sorted(logged), [f"Q{i:04d}" for i in range(1, 51)])


@unittest.skipUnless(HAVE_DUCKDB, "duckdb CLI not on PATH")
class TsqDuckdb(unittest.TestCase):
    def test_query_logs_and_returns_rows(self):
        with tempfile.TemporaryDirectory() as d:
            root = build_fixture(Path(d) / "out")
            s = tsq.Session(root, Path(d) / "case")
            qid, rows = s.query("SELECT _triage_host AS h, count(*) AS n FROM rbtriage_main GROUP BY 1",
                                "rows per host", order_by="1")
            self.assertEqual(qid, "Q0001")
            self.assertEqual(rows, [{"h": "HOSTA", "n": 1}, {"h": "HOSTB", "n": 1}])
            log = s.log.read_text(encoding="utf-8")
            self.assertIn("-- Q0001", log)
            self.assertIn("rows per host", log)
            qid2, _ = s.query("SELECT 1 AS one", "second")
            self.assertEqual(qid2, "Q0002")

    def test_max_rows_caps_output(self):
        with tempfile.TemporaryDirectory() as d:
            s = tsq.Session(build_fixture(Path(d) / "out"), Path(d) / "case")
            _, rows = s.query("SELECT * FROM range(10000)", "cap", max_rows=5)
            self.assertEqual(len(rows), 5)

    def test_failed_query_raises_and_is_logged(self):
        with tempfile.TemporaryDirectory() as d:
            s = tsq.Session(build_fixture(Path(d) / "out"), Path(d) / "case")
            with self.assertRaises(tsq.TsqError):
                s.query("SELECT * FROM no_such_view", "bad")
            self.assertIn("-- FAILED Q0001", s.log.read_text(encoding="utf-8"))

    def test_paths_with_spaces_and_quotes(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d) / "13Cube Windows Forensics" / "o'brien"
            s = tsq.Session(build_fixture(base / "out"), base / "case dir")
            _, rows = s.query("SELECT count(*) AS n FROM petriage_timeline", "spaces")
            self.assertEqual(rows, [{"n": 2}])

    def test_query_neutralises_text_by_default(self):
        with tempfile.TemporaryDirectory() as d:
            s = tsq.Session(build_fixture(Path(d) / "out", hostile_row=True), Path(d) / "case")
            sql = "SELECT FileName FROM rbtriage_main WHERE FileName LIKE 'line one%'"
            _, rows = s.query(sql, "hostile, cleaned")
            self.assertNotIn("\n", rows[0]["FileName"])
            self.assertNotIn("\x07", rows[0]["FileName"])
            self.assertIn("…[+", rows[0]["FileName"])
            _, raw = s.query(sql, "hostile, raw", raw=True)
            self.assertIn("\n", raw[0]["FileName"])

    def test_query_cleans_nested_list_and_struct_values(self):
        with tempfile.TemporaryDirectory() as d:
            s = tsq.Session(build_fixture(Path(d) / "out", hostile_row=True), Path(d) / "case")
            sql = ("SELECT [FileName] AS l, {'f': FileName} AS s FROM rbtriage_main "
                   "WHERE FileName LIKE 'line one%'")
            _, rows = s.query(sql, "hostile, nested")
            self.assertNotIn("\n", rows[0]["l"][0])
            self.assertNotIn("\x07", rows[0]["l"][0])
            self.assertIn("…[+", rows[0]["l"][0])
            self.assertNotIn("\n", rows[0]["s"]["f"])
            self.assertNotIn("\x07", rows[0]["s"]["f"])
            self.assertIn("…[+", rows[0]["s"]["f"])

    def test_order_by_applied_outside_limit_wrapper(self):
        with tempfile.TemporaryDirectory() as d:
            s = tsq.Session(build_fixture(Path(d) / "out"), Path(d) / "case")
            _, rows = s.query("SELECT _triage_host AS h FROM rbtriage_main", "order by desc",
                              order_by="h DESC")
            self.assertEqual([r["h"] for r in rows], ["HOSTB", "HOSTA"])

    def test_relative_path_views_load(self):
        with tempfile.TemporaryDirectory() as d:
            s = tsq.Session(build_fixture(Path(d) / "out", relative_paths=True), Path(d) / "case")
            _, rows = s.query("SELECT count(*) AS n FROM petriage_timeline", "relative paths")
            self.assertEqual(rows, [{"n": 2}])

    def test_fill_template_output_runs_on_suffixed_fixture(self):
        with tempfile.TemporaryDirectory() as d:
            s = tsq.Session(build_fixture(Path(d) / "out", host_column="_triage_host_1"), Path(d) / "case")
            sql = tsq.fill_template("SELECT {host} AS h, FileName FROM rbtriage_main "
                                    "WHERE strpos(lower(FileName), '{term}') > 0", s.datasets(), term="evil")
            _, rows = s.query(sql, "template")
            self.assertEqual(rows, [{"h": "HOSTA", "FileName": r"C:\tools\evil.exe"}])

    def test_fill_template_term_matches_case_insensitively(self):
        with tempfile.TemporaryDirectory() as d:
            s = tsq.Session(build_fixture(Path(d) / "out"), Path(d) / "case")
            sql = tsq.fill_template("SELECT FileName FROM rbtriage_main "
                                    "WHERE strpos(lower(FileName), '{term}') > 0", s.datasets(), term="EVIL.Exe")
            _, rows = s.query(sql, "template, mixed-case term")
            self.assertEqual(rows, [{"FileName": r"C:\tools\evil.exe"}])

    def test_has_view(self):
        with tempfile.TemporaryDirectory() as d:
            s = tsq.Session(build_fixture(Path(d) / "out", with_coverage=False), Path(d) / "case")
            self.assertTrue(s.has_view("rbtriage_main"))
            self.assertFalse(s.has_view("triage_coverage"))


if __name__ == "__main__":
    unittest.main()
