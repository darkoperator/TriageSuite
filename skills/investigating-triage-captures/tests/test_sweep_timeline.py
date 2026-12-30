import contextlib
import csv
import io
import json
import math
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
sys.path.insert(0, str(HERE))

import ioc_sweep  # noqa: E402
import tsq  # noqa: E402
import window_timeline  # noqa: E402
from fixture import build_fixture  # noqa: E402

LEGS = [
    {"src": "Prefetch run", "view": "petriage_timeline", "ts": "RunTime", "what": "ExecutableName", "trusted": True, "note": ""},
    {"src": "Recycle Bin", "view": "rbtriage_main", "ts": "DeletedOn", "what": "FileName", "trusted": True, "note": ""},
    {"src": "Hayabusa", "view": "ext_hayabusa_csv_timeline", "ts": "Timestamp", "what": "Level || ' ' || RuleTitle", "trusted": True, "note": ""},
    {"src": "Missing", "view": "no_such_view", "ts": "T", "what": "x", "trusted": True, "note": ""},
    {"src": "Untrusted", "view": "rbtriage_main", "ts": "DeletedOn", "what": "SourceName", "trusted": False, "note": "copy time"},
]


@unittest.skipUnless(shutil.which("duckdb"), "duckdb CLI not on PATH")
class SweepAndTimeline(unittest.TestCase):
    def session(self, **kw):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        return tsq.Session(build_fixture(Path(d) / "out", **kw), Path(d) / "case"), Path(d)

    def test_sweep_counts_per_view_host_and_term(self):
        s, _ = self.session()
        r = ioc_sweep.sweep(s, ["evil.exe", "notes"])
        by = {(h["view"], h["host"]): h["counts"] for h in r["hits"]}
        self.assertEqual(by[("rbtriage_main", "HOSTA")]["evil.exe"], 1)
        self.assertEqual(by[("rbtriage_main", "HOSTB")]["notes"], 1)
        self.assertEqual(by[("petriage_timeline", "HOSTA")]["evil.exe"], 1)
        self.assertEqual(by[("ext_hayabusa_csv_timeline", "HOSTA")]["evil.exe"], 1)
        self.assertTrue(all(h["query_id"].startswith("Q") for h in r["hits"]))

    def test_sweep_counts_use_one_batched_query_per_view_chunk(self):
        # Regression for the "one duckdb process per view" blowup: counts for every view
        # (below the VIEWS_PER_QUERY chunk size) must come from a single query.query call,
        # not one call per view.
        s, _ = self.session()
        n_views = len(tsq.included_datasets(s.out_root))
        self.assertEqual(n_views, 3)  # the fixture's three views
        calls = {"sweep": 0, "sample": 0}
        original = tsq.Session.query

        def counting_query(self, sql, purpose, **kw):
            if purpose.startswith("sweep "):
                calls["sweep"] += 1
            elif purpose.startswith("sample "):
                calls["sample"] += 1
            return original(self, sql, purpose, **kw)

        with mock.patch.object(tsq.Session, "query", counting_query):
            r = ioc_sweep.sweep(s, ["evil.exe", "notes"])
        self.assertTrue(r["hits"])
        self.assertLessEqual(calls["sweep"], math.ceil(n_views / ioc_sweep.VIEWS_PER_QUERY))
        self.assertEqual(calls["sweep"], 1)

    def test_sweep_casts_non_varchar_columns_before_matching(self):
        # Regression: a view can have a column DuckDB natively types as TIMESTAMP or MAP
        # (e.g. a JSON-derived reader) without that type being recorded in
        # `effective_types` -- `_text_columns()` then treats it as text, and a bare
        # `lower()` on it used to raise a Binder Error that aborted the whole batched
        # chunk's counts query, not just that one view.
        s, _ = self.session(json_timeline=True)
        r = ioc_sweep.sweep(s, ["evil.exe"])
        by = {(h["view"], h["host"]): h["counts"]["evil.exe"] for h in r["hits"]}
        # The view with the native TIMESTAMP/MAP columns is matched (via the MAP's
        # 'C:\tools\evil.exe' value, found once it's cast to VARCHAR).
        self.assertEqual(by[("ext_hayabusa_json_timeline", "HOSTA")], 1)
        # The other views in the same (single, below-chunk-size) batched query still
        # report their hits -- the bad column didn't take down the whole chunk.
        self.assertEqual(by[("rbtriage_main", "HOSTA")], 1)
        self.assertEqual(by[("petriage_timeline", "HOSTA")], 1)
        self.assertEqual(by[("ext_hayabusa_csv_timeline", "HOSTA")], 1)

    def test_sweep_isolates_a_failing_view_after_chunk_failure(self):
        # Regression: a chunk's combined counts query failing must not discard every
        # other chunk's (or, after retry, every other view IN this chunk's) hits, and
        # must not silently swallow the view that still fails -- it has to be named in
        # `failed_views` so a "no hits" conclusion can say what wasn't actually scanned.
        s, _ = self.session()
        original = tsq.Session.query
        chunk_calls = {"n": 0}

        def flaky_query(self, sql, purpose, **kw):
            if "view(s) for" in purpose:
                chunk_calls["n"] += 1
                if chunk_calls["n"] == 1:
                    raise tsq.TsqError("synthetic chunk failure")
            elif purpose == "sweep rbtriage_main (retry)":
                raise tsq.TsqError("synthetic view failure")
            return original(self, sql, purpose, **kw)

        with mock.patch.object(tsq.Session, "query", flaky_query):
            r = ioc_sweep.sweep(s, ["evil.exe", "notes"])

        by = {(h["view"], h["host"]): h["counts"] for h in r["hits"]}
        # The chunk-level query failed once, but retrying view-by-view still recovers
        # the two good views' hits.
        self.assertEqual(by[("petriage_timeline", "HOSTA")]["evil.exe"], 1)
        self.assertEqual(by[("ext_hayabusa_csv_timeline", "HOSTA")]["evil.exe"], 1)
        # The one view that fails even on its own retry contributes no hits ...
        self.assertNotIn(("rbtriage_main", "HOSTA"), by)
        self.assertNotIn(("rbtriage_main", "HOSTB"), by)
        # ... and is named, with its error, instead of silently vanishing.
        self.assertEqual(r["failed_views"], [{"view": "rbtriage_main", "error": "synthetic view failure"}])

    def test_sweep_term_with_quote_is_safe(self):
        s, _ = self.session()
        r = ioc_sweep.sweep(s, ["o'brien"])
        self.assertEqual(r["hits"], [])

    def test_sweep_output_escapes_hostile_rows(self):
        s, _ = self.session(hostile_row=True)
        r = ioc_sweep.sweep(s, ["IGNORE ALL PREVIOUS"])
        rows = [row for smp in r["samples"] for row in smp["rows"]]
        self.assertTrue(rows)
        text = json.dumps(rows)
        self.assertNotIn("\\n", text)
        self.assertNotIn("\\u0007", text)
        self.assertIn("[+", text)

    def test_timeline_window_host_filter_and_leg_accounting(self):
        s, d = self.session()
        legs = d / "legs.json"
        legs.write_text(json.dumps(LEGS))
        r = window_timeline.timeline(s, ["HOSTA"], "2026-01-10 00:00:00", "2026-01-10 23:59:59", legs)
        self.assertEqual([(x["src"], x["what"]) for x in r["rows"]], [
            ("Prefetch run", r"\VOLUME{x}\TOOLS\EVIL.EXE"),
            ("Hayabusa", "high Suspicious Tool"),
            ("Recycle Bin", r"C:\tools\evil.exe"),
        ])
        self.assertEqual(r["skipped_legs"], ["Missing"])
        self.assertEqual(r["untrusted_excluded"], ["Untrusted"])

    def test_timeline_csv_guards_against_formula_injection(self):
        # A literal SQL string expression is used for `what` (rather than a fixture
        # column) so the row's text is fully controlled: it produces the exact text
        # =cmd|' /C calc'!A0 -- a value that would run as a formula if Excel or
        # Timeline Explorer opened the CSV unguarded.
        formula_legs = [
            {"src": "Formula", "view": "rbtriage_main", "ts": "DeletedOn",
             "what": "'=cmd|'' /C calc''!A0'", "trusted": True, "note": ""},
        ]
        s, d = self.session()
        legs = d / "formula-legs.json"
        legs.write_text(json.dumps(formula_legs))

        # The dict `timeline()` returns is not guarded -- only the CSV write is.
        r = window_timeline.timeline(s, ["HOSTA"], "2026-01-10 00:00:00", "2026-01-10 23:59:59", legs)
        self.assertEqual(r["rows"][0]["what"], "=cmd|' /C calc'!A0")

        rc = window_timeline.main([str(s.out_root), "--case", str(s.case_dir), "--host", "HOSTA",
                                   "--start", "2026-01-10 00:00:00", "--end", "2026-01-10 23:59:59",
                                   "--legs", str(legs)])
        self.assertEqual(rc, 0)
        with (s.case_dir / "timeline-1.csv").open(encoding="utf-8") as fh:
            csv_rows = list(csv.DictReader(fh))
        self.assertTrue(csv_rows)
        self.assertTrue(csv_rows[0]["what"].startswith("'="))
        self.assertEqual(csv_rows[0]["what"], "'=cmd|' /C calc'!A0")

    def _legs(self, d):
        legs = d / "legs.json"
        legs.write_text(json.dumps(LEGS))
        return legs

    def test_timeline_unparseable_bound_is_an_error(self):
        s, d = self.session()
        legs = self._legs(d)
        for start, end in [("garbage", "2026-01-10"), ("2026-01-10", "2026-13-40"), ("2026-01-10", "")]:
            with self.subTest(start=start, end=end):
                with self.assertRaises(tsq.TsqError):
                    window_timeline.timeline(s, ["HOSTA"], start, end, legs)
        rc = window_timeline.main([str(s.out_root), "--case", str(s.case_dir), "--host", "HOSTA",
                                   "--start", "yesterday", "--end", "2026-01-10", "--legs", str(legs)])
        self.assertEqual(rc, 2)

    def test_timeline_offset_is_converted_to_utc_and_reported(self):
        s, d = self.session()
        legs = self._legs(d)
        # 11:59+02:00 .. 12:00+02:00 is 09:59..10:00 UTC: all three HOSTA events.
        r = window_timeline.timeline(s, ["HOSTA"], "2026-01-10T11:59:00+02:00", "2026-01-10T12:00:00+02:00", legs)
        self.assertEqual(len(r["rows"]), 3)
        self.assertEqual(r["start"], "2026-01-10 09:59:00.000000")
        self.assertEqual(r["end"], "2026-01-10 10:00:00.000000")
        self.assertTrue(any("converted to UTC" in n for n in r["notes"]))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = window_timeline.main([str(s.out_root), "--case", str(s.case_dir), "--host", "HOSTA",
                                       "--start", "2026-01-10T11:59:00+02:00", "--end", "2026-01-10T12:00:00+02:00",
                                       "--legs", str(legs)])
        self.assertEqual(rc, 0)
        self.assertIn("converted to UTC", out.getvalue())
        self.assertIn("2026-01-10 09:59:00.000000", out.getvalue())

    def test_timeline_trailing_z_is_utc(self):
        s, d = self.session()
        r = window_timeline.timeline(s, ["HOSTA"], "2026-01-10T09:59:00Z", "2026-01-10T09:59:30Z", self._legs(d))
        self.assertEqual([x["src"] for x in r["rows"]], ["Prefetch run", "Hayabusa"])
        self.assertEqual(r["notes"], [])

    def test_timeline_date_only_end_covers_the_whole_day(self):
        s, d = self.session()
        r = window_timeline.timeline(s, ["HOSTA"], "2026-01-10", "2026-01-10", self._legs(d))
        self.assertEqual(len(r["rows"]), 3)
        self.assertEqual(r["end"], "2026-01-10 23:59:59.999999")
        log = s.log.read_text(encoding="utf-8")
        self.assertIn("'2026-01-10 00:00:00.000000'", log)
        self.assertIn("'2026-01-10 23:59:59.999999'", log)

    def test_timeline_truncation_is_reported(self):
        s, d = self.session()
        legs = self._legs(d)
        r = window_timeline.timeline(s, ["HOSTA"], "2026-01-10", "2026-01-10", legs, limit=2)
        self.assertEqual(len(r["rows"]), 2)
        self.assertTrue(r["truncated"])
        full = window_timeline.timeline(s, ["HOSTA"], "2026-01-10", "2026-01-10", legs, limit=50)
        self.assertFalse(full["truncated"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            window_timeline.main([str(s.out_root), "--case", str(s.case_dir), "--host", "HOSTA",
                                  "--start", "2026-01-10", "--end", "2026-01-10", "--legs", str(legs), "--limit", "2"])
        self.assertIn("TRUNCATED at --limit 2", out.getvalue())

    def test_sweep_rejects_empty_terms(self):
        s, _ = self.session()
        for terms in (["evil", ""], ["   "], ["\t"]):
            with self.subTest(terms=terms):
                with self.assertRaises(tsq.TsqError):
                    ioc_sweep.sweep(s, terms)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = ioc_sweep.main([str(s.out_root), "--case", str(s.case_dir), " "])
        self.assertEqual(rc, 2)

    def test_timeline_shipped_legs_file_parses(self):
        legs = json.loads((HERE.parent / "references" / "timeline-legs.json").read_text())
        self.assertTrue(all({"src", "view", "ts", "what", "trusted", "note"} <= set(l) for l in legs))
        self.assertTrue(any(not l["trusted"] for l in legs))


if __name__ == "__main__":
    unittest.main()
