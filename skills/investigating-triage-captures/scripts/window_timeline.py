"""Cross-artifact timeline for one or more hosts inside a time window (UTC).

Legs come from references/timeline-legs.json. Legs whose view is absent are
listed as skipped; legs marked untrusted are excluded unless asked for, and
listed so the reason is visible.

Bounds are ISO-8601 (`2026-02-08 17:00`, `2026-02-08T17:00:00Z`, `2026-02-08`). A bound
with an offset (`+02:00`) is converted to UTC and the conversion is printed; a bound
without one is taken as UTC. A date-only --end means the end of that day. When the
result hits --limit it is reported as TRUNCATED: the window is then not fully covered.

Example: window_timeline.py <out> --case ./case --host HOST1 --start '2026-02-08 17:00' --end '2026-02-08 20:00'
"""
from __future__ import annotations

import argparse
import csv
import datetime as _dt
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tsq  # noqa: E402

DEFAULT_LEGS = Path(__file__).resolve().parent.parent / "references" / "timeline-legs.json"

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(value):
    """Guard against CSV formula injection: a cell starting with =, +, -, @, TAB or CR
    can be interpreted as a formula by Excel or Timeline Explorer. This affects only the
    CSV file written by the CLI -- the dict `timeline()` returns, any JSON, and stdout
    keep the original text."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(FORMULA_PREFIXES) else text


DATE_ONLY = re.compile(r"^\d{4}-\d{2}-\d{2}$")
SQL_FORMAT = "%Y-%m-%d %H:%M:%S.%f"


def parse_bound(value: str, name: str, end_of_day: bool = False):
    """(naive UTC datetime, note or None) for one window bound. A trailing `Z` is UTC; an
    explicit offset is converted to UTC and a note says so; a date-only value is the start
    of that day, or its end (23:59:59.999999) when `end_of_day`. Unparseable -> TsqError."""
    text = str(value).strip()
    if DATE_ONLY.match(text) and end_of_day:
        text += "T23:59:59.999999"
    iso = text[:-1] + "+00:00" if text[-1:] in ("Z", "z") else text
    try:
        parsed = _dt.datetime.fromisoformat(iso)
    except ValueError:
        raise tsq.TsqError(f"--{name} {value!r} is not an ISO-8601 date/time "
                           "(e.g. 2026-02-08, '2026-02-08 17:00', 2026-02-08T17:00:00Z)") from None
    note = None
    if parsed.tzinfo is not None:
        offset = parsed.utcoffset()
        parsed = parsed.astimezone(_dt.timezone.utc).replace(tzinfo=None)
        if offset:
            note = f"--{name} {value} converted to UTC: {parsed.strftime(SQL_FORMAT)}"
    return parsed, note


def timeline(session, hosts: list, start: str, end: str, legs_path: Path = DEFAULT_LEGS,
             include_untrusted: bool = False, src_regex=None, limit: int = 2000) -> dict:
    start_dt, start_note = parse_bound(start, "start")
    end_dt, end_note = parse_bound(end, "end", end_of_day=True)
    notes = [n for n in (start_note, end_note) if n]
    lo, hi = start_dt.strftime(SQL_FORMAT), end_dt.strftime(SQL_FORMAT)
    legs = json.loads(Path(legs_path).read_text(encoding="utf-8"))
    by_view = {d["view"]: d for d in tsq.included_datasets(session.out_root)}
    rx = re.compile(src_regex) if src_regex else None
    parts, skipped, untrusted = [], [], []
    host_list = ", ".join(tsq.quote_literal(h) for h in hosts)
    for leg in legs:
        if rx and not rx.search(leg["src"]):
            continue
        if not leg.get("trusted", True) and not include_untrusted:
            untrusted.append(leg["src"])
            continue
        d = by_view.get(leg["view"])
        if d is None:
            skipped.append(leg["src"])
            continue
        host = tsq.quote_ident(tsq.host_column(d))
        ts = f"TRY_CAST({leg['ts']} AS TIMESTAMP)"
        where = f"({leg['where']}) AND " if leg.get("where") else ""
        parts.append(
            f"SELECT {host}::VARCHAR AS host, {ts} AS ts, {tsq.quote_literal(leg['src'])} AS src, "
            f"CAST(({leg['what']}) AS VARCHAR) AS what FROM {tsq.quote_ident(leg['view'])} "
            f"WHERE {where}{host} IN ({host_list}) AND {ts} BETWEEN CAST({tsq.quote_literal(lo)} AS TIMESTAMP) "
            f"AND CAST({tsq.quote_literal(hi)} AS TIMESTAMP)")
    base = {"skipped_legs": skipped, "untrusted_excluded": untrusted, "start": lo, "end": hi, "notes": notes}
    if not parts:
        return {"rows": [], "query_id": None, "truncated": False, **base}
    sql = "SELECT host, strftime(ts, '%Y-%m-%d %H:%M:%S') AS ts, src, what FROM (" + "\nUNION ALL\n".join(parts) + ")"
    qid, rows = session.query(sql, f"timeline {','.join(hosts)} {lo}..{hi} UTC", max_rows=limit,
                               order_by="ts, src, what")
    return {"rows": rows, "query_id": qid, "truncated": bool(limit) and len(rows) == limit, **base}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("out_root")
    ap.add_argument("--case", required=True)
    ap.add_argument("--host", action="append", required=True)
    ap.add_argument("--start", required=True)
    ap.add_argument("--end", required=True)
    ap.add_argument("--legs", type=Path, default=DEFAULT_LEGS)
    ap.add_argument("--src", help="regex limiting legs by src name")
    ap.add_argument("--include-untrusted", action="store_true")
    ap.add_argument("--limit", type=int, default=2000)
    a = ap.parse_args(argv)
    try:
        s = tsq.Session(a.out_root, a.case)
        r = timeline(s, a.host, a.start, a.end, a.legs, a.include_untrusted, a.src, a.limit)
    except (tsq.TsqError, re.error) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    n = len(list(s.case_dir.glob("timeline-*.csv"))) + 1
    out = s.case_dir / f"timeline-{n}.csv"
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["host", "ts", "src", "what"])
        w.writeheader()
        for row in r["rows"]:
            w.writerow({k: csv_safe(v) for k, v in row.items()})
    for note in r["notes"]:
        print(note)
    print(f"Window (UTC): {r['start']} .. {r['end']}")
    print(f"{len(r['rows'])} rows ({r['query_id']}) -> {out}")
    if r["truncated"]:
        print(f"TRUNCATED at --limit {a.limit}: the window is NOT fully covered; narrow it or raise --limit")
    if r["skipped_legs"]:
        print("Skipped (view not in this run): " + ", ".join(r["skipped_legs"]))
    if r["untrusted_excluded"]:
        print("Excluded as untrusted timestamps: " + ", ".join(r["untrusted_excluded"]))
    for row in r["rows"][:50]:
        print(f"{row['ts']}  {row['host']}  {row['src']:<22}  {row['what']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
