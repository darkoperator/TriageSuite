"""Orient on a TriageSuite output root: hosts, time zones, what was collected,
what failed, and how far back each artifact reaches on each host.

Every later "not found" must be checked against the coverage this prints.
Coverage comes from one query over all hosts, bounded by --host-timeout. If that fails or times
out, it is computed one host at a time (each bounded by the same timeout), plus a last query for
rows whose host is not in the manifest or a Processed-* directory, and orient.md/orient.json are
rewritten after each host. Until coverage finishes the header says "partial: N of M hosts" and
hosts not yet done are listed as "coverage pending"; a host whose query fails or times out is
listed as "coverage unavailable" with the reason.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tsq  # noqa: E402

SYSINFO_LABELS = ("Computer name", "Operating system", "Build", "Time zone", "Last shutdown")
EXTERNAL_TIMESTAMPED = ("ext_hayabusa-csv", "ext_hayabusa-json")
LOG_PREFIX = re.compile(r"^([a-z][a-z -]{2,30}):\s")

# The TriageSuite version whose output no longer has the defects below. Keep in step with the
# plan's "Fix version" constraint.
FIXED_IN = "0.3.1"
KNOWN_ISSUES = [
    {"affected": "mftriage_mft.Copied",
     "issue": "true only when all $SI and $FN timestamps are equal; compute LastModified0x10 < Created0x10 yourself"},
    {"affected": "mftriage_mft.UpdateSequenceNumber",
     "issue": "read from the wrong $SI offset; mostly 0 -- use mftriage_usn for USNs"},
    {"affected": "mftriage_mft.SecurityId", "issue": "read from the wrong $SI offset (holds OwnerId)"},
    {"affected": "mftriage_mft.ParentPath",
     "issue": "'.' for both the volume root and an unresolved parent -- '.' alone does not mean root"},
    {"affected": "CaseInfo SysInfo.txt (Last shutdown, Time zone, Computer name)",
     "issue": "may come from the RegBack hive copy; confirm in retriage_batch where HivePath is not RegBack"},
    {"affected": "SrumNetTriage SessionSummary.TotalConnectedSeconds",
     "issue": "sums a cumulative counter; overcounts -- use max(ConnectedTime) per ConnectStartTime"},
    {"affected": "ThreatHunting/TTPSummary.csv",
     "issue": "empty unless Hayabusa ran with a MITRE-bearing profile (verbose/super-verbose)"},
    {"affected": "pcatriage_* views", "issue": "absent -- no PCA parser before this version"},
]
for _i in KNOWN_ISSUES:
    _i["fixed_in"] = FIXED_IN


def _version_tuple(v: str):
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def known_issues_for(version):
    """Issues present in output from `version`. Unknown version: assume all are present."""
    if not version or not re.search(r"\d", version):
        return list(KNOWN_ISSUES)
    return [] if _version_tuple(version) >= _version_tuple(FIXED_IN) else list(KNOWN_ISSUES)


def coverage_sql(datasets: list) -> str:
    """Same shape as TriageSuite's generated triage_coverage view, for older output roots."""
    legs = []
    for d in datasets:
        host = tsq.quote_ident(tsq.host_column(d))
        cols = [(c, t.get("time_semantics") or "unknown") for c, t in sorted(d.get("effective_types", {}).items())
                if t.get("sql_type") == "TIMESTAMP"]
        if d["tool"] in EXTERNAL_TIMESTAMPED and "Timestamp" in d.get("columns", []):
            cols.append(("Timestamp", "utc"))
        head = (f"SELECT {tsq.quote_literal(d['view'])} AS view_name, {tsq.quote_literal(d['tool'])} AS tool, "
                f"{tsq.quote_literal(d['dataset_id'])} AS dataset_id, {host}::VARCHAR AS host, ")
        tail = f" FROM {tsq.quote_ident(d['view'])} GROUP BY {host}"
        if not cols:
            legs.append(head + "NULL::VARCHAR AS ts_column, NULL::VARCHAR AS time_semantics, count(*)::BIGINT AS row_count, "
                        "NULL::BIGINT AS ts_non_null, NULL::TIMESTAMP AS min_ts, NULL::TIMESTAMP AS max_ts" + tail)
        for c, sem in cols:
            e = f"TRY_CAST({tsq.quote_ident(c)} AS TIMESTAMP)"
            legs.append(head + f"{tsq.quote_literal(c)} AS ts_column, {tsq.quote_literal(sem)} AS time_semantics, "
                        f"count(*)::BIGINT AS row_count, count({e})::BIGINT AS ts_non_null, min({e}) AS min_ts, "
                        f"max({e}) AS max_ts" + tail)
    if not legs:
        return ("SELECT NULL::VARCHAR AS view_name, NULL::VARCHAR AS tool, NULL::VARCHAR AS dataset_id, "
                "NULL::VARCHAR AS host, NULL::VARCHAR AS ts_column, NULL::VARCHAR AS time_semantics, "
                "NULL::BIGINT AS row_count, NULL::BIGINT AS ts_non_null, NULL::TIMESTAMP AS min_ts, "
                "NULL::TIMESTAMP AS max_ts WHERE false")
    return "\nUNION ALL\n".join(legs)


def _sysinfo(host_dir: Path) -> dict:
    out = {}
    for f in sorted(host_dir.glob("CaseInfo/*_SysInfo.txt")):
        for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
            label, _, value = line.partition(": ")
            if label in SYSINFO_LABELS:
                out[label] = value.strip()
    return out


def _host_dirs(out_root: Path) -> dict:
    dirs = {}
    for p in sorted(out_root.glob("Processed-*")):
        m = re.match(r"^Processed-(.+)-\d{4}-\d{2}-\d{2}T\d{6}Z$", p.name)
        if m and p.is_dir():
            dirs[m.group(1)] = p
    return dirs


def _tool_status(t: dict) -> str:
    if not t.get("files_matched"):
        return "not-collected"
    if t.get("failed") or t.get("corrupt") or t.get("unreadable"):
        return "errors"
    # Read only in part: an event log that lost chunks still counts as parsed.
    if t.get("damaged"):
        return "damaged"
    return "ok" if t.get("records") else "empty"


UNLISTED = "(hosts not listed)"


def orient(session: "tsq.Session", progress=None, host_timeout: float | None = None) -> dict:
    """Build the orientation. `progress(r)`, if given, is called with the partial result
    before coverage starts and again after each host's coverage completes or fails.
    `host_timeout` bounds each coverage query (seconds): the all-hosts query and, if that fails,
    each per-host query."""
    root = session.out_root
    manifest_path = root / "run_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.is_file() else {"hosts": []}
    dirs = _host_dirs(root)
    hosts, tools, logs = [], [], []
    for h in manifest.get("hosts", []):
        name = h.get("host", "?")
        hosts.append({"host": name, "os": h.get("os"), "sysinfo": _sysinfo(dirs[name]) if name in dirs else {}})
        for t in h.get("tools", []):
            tools.append({"host": name, "tool": t.get("tool"), "files_matched": t.get("files_matched", 0),
                          "records": t.get("records", 0), "failed": t.get("failed", 0), "corrupt": t.get("corrupt", 0),
                          "unreadable": t.get("unreadable", 0), "status": _tool_status(t)})
    for name, hdir in dirs.items():
        for log in sorted(hdir.glob("process_logs/*.log")):
            counts = {}
            for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
                m = LOG_PREFIX.match(line)
                if m:
                    counts[m.group(1)] = counts.get(m.group(1), 0) + 1
            logs.append({"host": name, "tool": log.stem, "counts": counts})
    if session.has_view("triage_coverage"):
        source, sql = "coverage.sql", "SELECT * FROM triage_coverage"
    else:
        source, sql = "computed", f"SELECT * FROM ({coverage_sql(tsq.included_datasets(root))}) AS cov"
    version = manifest.get("orchestrator_version")
    names = list(dict.fromkeys([h["host"] for h in hosts] + list(dirs)))
    r = {"hosts": hosts, "tools": tools, "process_logs": logs, "coverage": [], "coverage_source": source,
         "coverage_unavailable": [], "coverage_pending": list(names), "coverage_total": len(names),
         "coverage_mode": "all hosts", "coverage_fallback_reason": None, "coverage_complete": False,
         "version": version, "known_issues": known_issues_for(version)}
    if progress:
        progress(r)

    def run(where, purpose):
        _, cov = session.query(sql + where + " ORDER BY host, view_name, ts_column", purpose,
                               max_rows=None, timeout=host_timeout)
        for c in cov:
            c["placeholder_min"] = bool(c.get("min_ts")) and str(c["min_ts"]) < "1990"
        return cov

    # One unscoped query first: on a large run it is far faster than per-host filters over the
    # UNION ALL view. Only if it fails or times out, fall back to one query per host, then a
    # last query for rows whose host is in neither list (or NULL), so none are dropped.
    try:
        r["coverage"] = run("", "coverage matrix")
        r["coverage_pending"] = []
    except tsq.TsqError as e:
        if not names:
            r["coverage_unavailable"].append({"host": UNLISTED, "error": tsq.safe_cell(str(e), 300)})
            r["coverage_pending"] = []
        else:
            r["coverage_mode"] = "per host"
            r["coverage_fallback_reason"] = tsq.safe_cell(str(e), 300)
            listed = ", ".join(tsq.quote_literal(n) for n in names)
            scopes = [(n, f" WHERE host = {tsq.quote_literal(n)}", f"coverage matrix, host {n}") for n in names]
            scopes.append((UNLISTED, f" WHERE host IS NULL OR host NOT IN ({listed})",
                           f"coverage matrix, {UNLISTED}"))
            r["coverage_pending"] = [n for n, _, _ in scopes]
            if progress:
                progress(r)
            for name, where, purpose in scopes:
                try:
                    r["coverage"].extend(run(where, purpose))
                except tsq.TsqError as err:
                    r["coverage_unavailable"].append({"host": name, "error": tsq.safe_cell(str(err), 300)})
                r["coverage_pending"].remove(name)
                if progress:
                    progress(r)
    r["coverage_complete"] = True
    return r


def to_markdown(r: dict) -> str:
    lines = ["# Orientation", "", "## Hosts", "", "| Host | OS | Time zone | Last shutdown |", "|---|---|---|---|"]
    for h in r["hosts"]:
        s = h["sysinfo"]
        lines.append(f"| {tsq.safe_cell(h['host'])} | {tsq.safe_cell(s.get('Operating system', h.get('os')))} | "
                     f"{tsq.safe_cell(s.get('Time zone'))} | {tsq.safe_cell(s.get('Last shutdown'))} |")
    if r.get("known_issues"):
        lines += ["", f"## Known issues in this output (TriageSuite {r.get('version') or 'version unknown'}; "
                      f"fixed in {FIXED_IN})", "",
                  "These columns are unreliable in this output. Do not base a finding on them alone.", "",
                  "| Affected | Issue |", "|---|---|"]
        for i in r["known_issues"]:
            lines.append(f"| {i['affected']} | {i['issue']} |")
    lines += ["", "## Tools not collected or with errors", "", "| Host | Tool | Status | Files | Records |", "|---|---|---|---|---|"]
    for t in r["tools"]:
        if t["status"] != "ok":
            lines.append(f"| {tsq.safe_cell(t['host'])} | {tsq.safe_cell(t['tool'])} | {t['status']} | {t['files_matched']} | {t['records']} |")
    lines += ["", "## Process-log entries (skipped/failed files)", "", "| Host | Tool | Counts |", "|---|---|---|"]
    for p in r["process_logs"]:
        if p["counts"]:
            counts = ", ".join(f"{k}: {v}" for k, v in sorted(p["counts"].items()))
            lines.append(f"| {tsq.safe_cell(p['host'])} | {tsq.safe_cell(p['tool'])} | {tsq.safe_cell(counts)} |")
    partial = ""
    if not r.get("coverage_complete", True):
        total = r.get("coverage_total", 0)
        done = total - len([h for h in r.get("coverage_pending", []) if h != UNLISTED])
        partial = f"partial: {done} of {total} hosts; "
    lines += ["", f"## Coverage ({partial}source: {r['coverage_source']}; all times UTC)", ""]
    if r.get("coverage_fallback_reason"):
        lines += [f"The all-hosts coverage query failed ({r['coverage_fallback_reason']}); coverage was "
                  "computed per host.", ""]
    lines += ["| Host | View | Timestamp column | Rows | Earliest | Latest |", "|---|---|---|---|---|---|"]
    for c in r["coverage"]:
        flag = " (placeholder)" if c.get("placeholder_min") else ""
        lines.append(f"| {c.get('host')} | {c.get('view_name')} | {c.get('ts_column') or '—'} | {c.get('row_count')} | "
                     f"{c.get('min_ts') or '—'}{flag} | {c.get('max_ts') or '—'} |")
    for u in r.get("coverage_unavailable", []):
        lines.append(f"| {tsq.safe_cell(u['host'])} | coverage unavailable | — | — | — | — |")
    for h in r.get("coverage_pending", []):
        lines.append(f"| {tsq.safe_cell(h)} | coverage pending | — | — | — | — |")
    if r.get("coverage_unavailable"):
        lines += ["", "Coverage unavailable: no \"not found\" on these hosts can cite orient; query their "
                      "coverage directly and state it.", ""]
        for u in r["coverage_unavailable"]:
            lines.append(f"- {tsq.safe_cell(u['host'])}: {u['error']}")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("out_root")
    ap.add_argument("--case", required=True, help="case directory (outside the output root)")
    ap.add_argument("--host-timeout", type=float, default=300.0,
                    help="seconds allowed for each coverage query: all hosts, then per host on failure (default 300)")
    a = ap.parse_args(argv)
    try:
        s = tsq.Session(a.out_root, a.case)

        def write(partial):
            (s.case_dir / "orient.json").write_text(json.dumps(partial, indent=1, default=str), encoding="utf-8")
            (s.case_dir / "orient.md").write_text(to_markdown(partial), encoding="utf-8")

        r = orient(s, progress=write, host_timeout=a.host_timeout)
    except tsq.TsqError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    write(r)
    print(to_markdown(r))
    return 0


if __name__ == "__main__":
    sys.exit(main())
