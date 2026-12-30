"""Find which views carry a column matching a concept, with declared types.

Example: find_columns.py <out> '(?i)sha1|hash'   find_columns.py <out> '.*' --type TIMESTAMP
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tsq  # noqa: E402


def find(out_root, pattern: str, sql_type):
    rx = re.compile(pattern)
    hits = []
    for d in tsq.included_datasets(tsq.find_out_root(out_root)):
        types = d.get("effective_types", {})
        for col in d.get("columns", []):
            t = types.get(col, {})
            declared = t.get("sql_type", "VARCHAR")
            if rx.search(col) and (sql_type is None or declared == sql_type):
                hits.append({"view": d["view"], "column": col, "sql_type": declared,
                             "time_semantics": t.get("time_semantics")})
    return hits


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("out_root")
    ap.add_argument("pattern")
    ap.add_argument("--type", dest="sql_type", choices=["TIMESTAMP", "BIGINT", "UBIGINT", "BOOLEAN", "VARCHAR"])
    a = ap.parse_args(argv)
    try:
        hits = find(a.out_root, a.pattern, a.sql_type)
    except (tsq.TsqError, re.error) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print("| View | Column | Type | Time semantics |\n|---|---|---|---|")
    for h in hits:
        print(f"| {h['view']} | {h['column']} | {h['sql_type']} | {h['time_semantics'] or ''} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
