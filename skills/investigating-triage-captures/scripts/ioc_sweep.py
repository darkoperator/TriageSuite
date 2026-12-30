"""Sweep one or more terms (names, hashes, IPs, accounts) across every text column of
every included view. Case-insensitive substring match. Each sweep scans every text
column of every included view -- on a large run, use --views REGEX to narrow which
views are scanned. Reports counts per view, host and term, plus a few sample rows per
view with evidence text neutralised.

Counts are gathered in batches of several views per duckdb invocation (rather than one
invocation per view), because a run with hundreds of views otherwise means hundreds of
duckdb process launches -- each one re-reading every view definition -- per sweep.

Example: ioc_sweep.py <out> --case ./case mimikatz 0a1b2c3d... 10.0.0.5
Example: ioc_sweep.py <out> --case ./case --views '^rbtriage_' mimikatz
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tsq  # noqa: E402

# Views per combined counts query. Chunking keeps any one query's SQL a reasonable size.
# It does NOT by itself isolate a failing view: a bad view's query error is a property of
# the combined SQL, so it fails the whole chunk. Isolation instead comes from retrying a
# failed chunk one view at a time (see `sweep()`) -- only a view that still fails alone
# ends up excluded, via `failed_views`.
VIEWS_PER_QUERY = 40


def _text_columns(d: dict) -> list:
    typed = d.get("effective_types", {})
    return [c for c in d.get("columns", []) if c not in typed]


def _pred(columns: list, term: str) -> str:
    """OR-of-columns substring predicate. Every column is cast to VARCHAR before
    `lower()`: a column can be a native TIMESTAMP, MAP, STRUCT, or number without that
    being recorded in `effective_types` (e.g. a JSON-derived view whose reader lets
    DuckDB infer types that datasets.json doesn't track) -- `lower()` alone only accepts
    VARCHAR and would abort the whole query (and, since counts are batched, the whole
    chunk of views) on the first such column."""
    t = tsq.quote_literal(term.lower())
    return ("(" + " OR ".join(f"strpos(lower(CAST({tsq.quote_ident(c)} AS VARCHAR)), {t}) > 0" for c in columns)
            + ")")


def _match_cols(cols: list, terms: list) -> list:
    """(alias, predicate expr) per term. Aliases (m0, m1, ...) are the same across every
    view so several views' per-row match legs can be UNION ALL'd and grouped together."""
    return [(tsq.quote_ident(f"m{i}"), _pred(cols, t)) for i, t in enumerate(terms)]


def _chunks(seq: list, n: int):
    for i in range(0, len(seq), n):
        yield seq[i:i + n]


def _counts_leg(d: dict, terms: list):
    """One view's contribution to a combined counts query: its own matching rows only
    (the OR-of-any-term filter is applied here, per view, before the UNION ALL), tagged
    with the view name, using the terms' shared m0..mN match-column aliases. Computes
    each term's match once per row -- not once in an outer WHERE and again per FILTER."""
    cols = _text_columns(d)
    if not cols:
        return None
    host = tsq.quote_ident(tsq.host_column(d))
    view = tsq.quote_ident(d["view"])
    match_cols = _match_cols(cols, terms)
    match_select = ", ".join(f"{expr} AS {alias}" for alias, expr in match_cols)
    any_match = " OR ".join(alias for alias, _ in match_cols)
    return (f"SELECT {tsq.quote_literal(d['view'])} AS view_name, {host}::VARCHAR AS host, {match_select} "
            f"FROM {view} WHERE {any_match}")


def _counts_sql(legs: list, aliases: list) -> str:
    counts = ", ".join(f"count(*) FILTER (WHERE {a}) AS {tsq.quote_ident('t' + str(i))}"
                       for i, a in enumerate(aliases))
    return f"SELECT view_name, host, {counts} FROM (" + "\nUNION ALL\n".join(legs) + ") GROUP BY 1, 2"


def _record_hits(hits: list, rows: list, qid: str, terms: list) -> None:
    for r in rows:
        hits.append({"view": r["view_name"], "host": r["host"], "query_id": qid,
                     "counts": {t: r[f"t{i}"] for i, t in enumerate(terms)}})


def sweep(session, terms: list, view_regex=None, per_view: int = 5) -> dict:
    if not terms or any(not str(t).strip() for t in terms):
        raise tsq.TsqError("every sweep term must be non-empty (an empty term matches every row)")
    rx = re.compile(view_regex) if view_regex else None
    datasets = [d for d in tsq.included_datasets(session.out_root)
               if (not rx or rx.search(d["view"])) and _text_columns(d)]
    aliases = [tsq.quote_ident(f"m{i}") for i in range(len(terms))]

    hits, failed_views = [], []
    for chunk in _chunks(datasets, VIEWS_PER_QUERY):
        chunk_legs = [(d, leg) for d in chunk if (leg := _counts_leg(d, terms)) is not None]
        if not chunk_legs:
            continue
        legs = [leg for _, leg in chunk_legs]
        counts_sql = _counts_sql(legs, aliases)
        try:
            qid, rows = session.query(counts_sql, f"sweep {len(legs)} view(s) for {len(terms)} term(s)",
                                      max_rows=None)
        except tsq.TsqError:
            # The chunk's combined query failed -- one bad view (e.g. a column DuckDB
            # can't cast/compare the way this view needs) took the whole chunk's SQL
            # down with it. Retry this chunk one view at a time so every view that's
            # actually fine still reports its hits; a view that still fails alone is
            # recorded in `failed_views` and the sweep keeps going.
            for d, leg in chunk_legs:
                try:
                    qid, rows = session.query(_counts_sql([leg], aliases), f"sweep {d['view']} (retry)",
                                              max_rows=None)
                except tsq.TsqError as e:
                    failed_views.append({"view": d["view"], "error": tsq.safe_cell(str(e), 300)})
                else:
                    _record_hits(hits, rows, qid, terms)
            continue
        _record_hits(hits, rows, qid, terms)

    views_with_hits = {h["view"] for h in hits}
    samples = []
    for d in datasets:
        if d["view"] not in views_with_hits:
            continue
        cols = _text_columns(d)
        host = tsq.quote_ident(tsq.host_column(d))
        view = tsq.quote_ident(d["view"])
        match_cols = _match_cols(cols, terms)
        match_select = ", ".join(f"{expr} AS {alias}" for alias, expr in match_cols)
        any_match = " OR ".join(alias for alias, _ in match_cols)
        inner_show = [host + "::VARCHAR AS _host"] + [tsq.quote_ident(c) for c in d.get("columns", [])]
        outer_show = ["_host"] + [tsq.quote_ident(c) for c in d.get("columns", [])]
        sample_sql = (f"SELECT {', '.join(outer_show)} FROM "
                      f"(SELECT {', '.join(inner_show)}, {match_select} FROM {view}) "
                      f"WHERE {any_match}")
        sq, srows = session.query(sample_sql, f"sample {d['view']}", max_rows=per_view)
        # Session.query already cleaned every string value; do not clean twice
        # (a second pass would re-truncate and hide the original length).
        samples.append({"view": d["view"], "query_id": sq, "rows": srows})
    return {"terms": terms, "hits": hits, "samples": samples, "failed_views": failed_views}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("out_root")
    ap.add_argument("--case", required=True)
    ap.add_argument("--views", help="regex limiting which views are swept")
    ap.add_argument("--per-view", type=int, default=5)
    ap.add_argument("terms", nargs="+")
    a = ap.parse_args(argv)
    try:
        s = tsq.Session(a.out_root, a.case)
        r = sweep(s, a.terms, a.views, a.per_view)
    except (tsq.TsqError, re.error) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    n = len(list(s.case_dir.glob("sweep-*.json"))) + 1
    (s.case_dir / f"sweep-{n}.json").write_text(json.dumps(r, indent=1), encoding="utf-8")
    print("| View | Host | " + " | ".join(tsq.safe_cell(t, 40) for t in a.terms) + " | Query |")
    print("|---|---|" + "---|" * len(a.terms) + "---|")
    for h in r["hits"]:
        print(f"| {h['view']} | {h['host']} | " + " | ".join(str(h["counts"][t]) for t in a.terms) + f" | {h['query_id']} |")
    if r["failed_views"]:
        print("\nWARNING: could not sweep " + str(len(r["failed_views"])) + " view(s) -- treat them as NOT "
              "checked, not as a clean result: " +
              ", ".join(f"{f['view']} ({f['error']})" for f in r["failed_views"]))
    print(f"\nSamples and full detail: {s.case_dir / f'sweep-{n}.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
