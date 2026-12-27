"""Shared helpers for investigating a TriageSuite output root through DuckDB.

Read-only by construction: DuckDB runs in memory (no database file), the views
are read from the output root's duckdb/ directory, and every query is logged to
<case_dir>/queries.sql -- which must live outside the output root.
"""
from __future__ import annotations

import datetime as _dt
import json
import re
import shutil
import subprocess
from contextlib import contextmanager
from pathlib import Path

try:  # POSIX
    import fcntl as _fcntl
except ImportError:  # Windows
    _fcntl = None
try:
    import msvcrt as _msvcrt
except ImportError:
    _msvcrt = None

CONTROL = re.compile(r"[\x00-\x1f\x7f]")
# Unicode format characters that can hide or reorder text (zero-width, bidi overrides, BOM).
FORMAT_CHARS = re.compile(r"[​-‏‪-‮⁦-⁩﻿]")
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
VIEW_FILES = ("views.sql", "stacks.sql", "coverage.sql", "events.sql", "timeline.sql")
# Statements that write files or open other databases. Matched only at a statement start:
# the beginning of the SQL, or after `;`, a newline or the end of a /* */ comment (a `--`
# comment ends at a newline). Keyword-anywhere matching would reject a SELECT whose string
# literal says "copied"; the cost of this anchor is that a literal containing e.g. "; copy"
# is rejected too, which is the safe direction.
WRITE_STATEMENT = re.compile(r"(?:^|[;\n]|\*/)\s*(COPY|EXPORT|ATTACH)\b", re.I)


class TsqError(RuntimeError):
    """A usage or query failure the caller should report, not swallow."""


def find_out_root(start) -> Path:
    p = Path(start).expanduser().resolve()
    for cand in (p, *p.parents):
        if (cand / "duckdb" / "views.sql").is_file():
            return cand
    raise TsqError(f"no duckdb/views.sql at or above {p} -- is this a TriageSuite output directory?")


def load_datasets(out_root: Path) -> dict:
    return json.loads((Path(out_root) / "duckdb" / "datasets.json").read_text(encoding="utf-8"))


def included_datasets(out_root: Path) -> list:
    return [d for d in load_datasets(out_root).get("datasets", [])
            if any(f.get("included_in_view") for f in d.get("files", []))]


def host_column(dataset: dict) -> str:
    return dataset.get("metadata_columns", {}).get("host", "_triage_host")


def quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def quote_literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


TEMPLATE_FROM = re.compile(r'\bFROM\s+"?([A-Za-z0-9_]+)"?', re.I)
PLACEHOLDER = re.compile(r"\{([a-z_]+)\}")


def fill_template(sql: str, datasets: list, **values: str) -> str:
    """Fill a behaviour-map template. `{host}` becomes the host metadata column of the
    template's first FROM view (it can be suffixed, e.g. `_triage_host_1`); every other
    `{name}` becomes `values[name]` with apostrophes doubled, for use inside '...'.
    `term` is lower-cased: templates compare it against `lower(column)`, so a term is
    matched case-insensitively."""
    if "{host}" in sql:
        m = TEMPLATE_FROM.search(sql)
        by_view = {d["view"]: d for d in datasets}
        column = host_column(by_view[m.group(1)]) if m and m.group(1) in by_view else "_triage_host"
        sql = sql.replace("{host}", quote_ident(column))

    def sub(m):
        name = m.group(1)
        if name not in values:
            raise TsqError(f"template needs a value for {{{name}}}")
        value = str(values[name])
        if name == "term":
            value = value.lower()
        return value.replace("'", "''")

    return PLACEHOLDER.sub(sub, sql)


def safe_cell(value, max_len: int = 300) -> str:
    """Render evidence text as inert data: control characters become spaces, Unicode
    format characters that can hide or reorder text (zero-width, bidi overrides, BOM)
    are dropped, and long values are truncated with a visible marker. Evidence is
    never instructions."""
    text = "" if value is None else str(value)
    text = CONTROL.sub(" ", text)
    text = FORMAT_CHARS.sub("", text)
    if len(text) > max_len:
        text = f"{text[:max_len]}…[+{len(text) - max_len} chars]"
    return text


def _clean(value):
    """Recursively apply `safe_cell` to strings nested inside LIST/STRUCT/MAP values
    (duckdb -json returns these as Python lists/dicts), leaving other types untouched."""
    if isinstance(value, str):
        return safe_cell(value)
    if isinstance(value, list):
        return [_clean(v) for v in value]
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items()}
    return value


class Session:
    def __init__(self, out_root, case_dir, duckdb_bin: str | None = None):
        self.out_root = find_out_root(out_root)
        self.case_dir = Path(case_dir).expanduser().resolve()
        if self.case_dir == self.out_root or self.out_root in self.case_dir.parents:
            raise TsqError("the case directory must be outside the TriageSuite output root: the output is evidence")
        self.duckdb = duckdb_bin or shutil.which("duckdb")
        if not self.duckdb:
            raise TsqError("duckdb CLI not found on PATH (https://duckdb.org/docs/installation)")
        self.case_dir.mkdir(parents=True, exist_ok=True)
        self.log = self.case_dir / "queries.sql"
        self._duckdb_dir = self.out_root / "duckdb"
        self._reads = [f for f in VIEW_FILES if (self._duckdb_dir / f).is_file()]

    @contextmanager
    def _locked_log(self):
        """Open queries.sql for appending under an exclusive lock, so several sessions (or
        processes) on one case directory never hand out the same query id.

        Ids are assigned at completion: the lock is held only while the next id is read from
        the log and the finished entry is appended, never while duckdb runs. The log is
        therefore in completion order. POSIX uses `fcntl.flock`; Windows uses
        `msvcrt.locking` on the first byte, which retries for about 10 s and then raises
        OSError. With neither available the lock is a no-op (best effort)."""
        with self.log.open("a+", encoding="utf-8") as fh:
            if _fcntl is not None:
                _fcntl.flock(fh.fileno(), _fcntl.LOCK_EX)
            elif _msvcrt is not None:
                fh.seek(0)
                _msvcrt.locking(fh.fileno(), _msvcrt.LK_LOCK, 1)
            try:
                yield fh
            finally:
                try:
                    fh.flush()
                finally:
                    if _fcntl is not None:
                        _fcntl.flock(fh.fileno(), _fcntl.LOCK_UN)
                    elif _msvcrt is not None:
                        fh.seek(0)
                        _msvcrt.locking(fh.fileno(), _msvcrt.LK_UNLCK, 1)

    @staticmethod
    def _next_id(fh) -> str:
        """The next id, from the locked log handle `fh`."""
        fh.seek(0)
        n = sum(1 for line in fh.read().splitlines() if re.match(r"^-- (FAILED )?Q\d{4} ", line))
        return f"Q{n + 1:04d}"

    def datasets(self) -> list:
        if not hasattr(self, "_datasets"):
            self._datasets = included_datasets(self.out_root)
        return self._datasets

    def query(self, sql: str, purpose: str, max_rows: int | None = 500, raw: bool = False,
              order_by: str | None = None, timeout: float | None = None):
        """Run one read-only query and log it. String values -- including those nested
        inside LIST/STRUCT/MAP results -- come back through `safe_cell` (evidence text is
        data, never instructions); pass `raw=True` only when the exact bytes matter, e.g.
        to copy a hash or a full path. `order_by` is applied outside the LIMIT wrapper
        (DuckDB doesn't guarantee a subquery's own ORDER BY survives being wrapped).
        `timeout` (seconds) kills duckdb and raises TsqError; the query is logged as FAILED.
        COPY, EXPORT and ATTACH statements are refused (see WRITE_STATEMENT): the session is
        read-only. DuckDB's spill directory is the case directory's .duckdb_tmp, never the
        output root (duckdb runs with the output root as cwd)."""
        body = sql.strip().rstrip(";")
        m = WRITE_STATEMENT.search(body)
        if m:
            raise TsqError(f"{m.group(1).upper()} is not allowed: sessions are read-only")
        if order_by:
            run = f"SELECT * FROM ({body}) AS q ORDER BY {order_by}"
            if max_rows:
                run += f" LIMIT {int(max_rows)}"
        elif max_rows:
            run = f"SELECT * FROM ({body}) AS q LIMIT {int(max_rows)}"
        else:
            run = body
        spill = quote_literal(str(self.case_dir / ".duckdb_tmp"))
        args = [self.duckdb, "-json", "-c", f"SET temp_directory={spill}"]
        for f in self._reads:
            # cwd is the output root (not duckdb/), because views.sql can contain read_csv
            # paths written relative to the output root (e.g. after `duckdb regenerate
            # --out .`); "duckdb/<file>" itself has no spaces, so no path quoting is needed.
            args += ["-c", f".read duckdb/{f}"]
        args += ["-c", run + ";"]
        timed_out = False
        try:
            proc = subprocess.run(args, capture_output=True, text=True, cwd=self.out_root, timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            proc = subprocess.CompletedProcess(args, -1, stdout="", stderr=f"timed out after {timeout}s")
        stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        # duckdb can print warnings (e.g. deprecation notices) to stdout, ANSI-coloured,
        # before the JSON array, and still exit 0 -- find where the JSON actually starts.
        stdout = ANSI.sub("", proc.stdout)
        warning_lines, rows, parse_error = [], [], None
        if proc.returncode == 0:
            stripped = stdout.strip()
            if stripped:
                lines = stdout.splitlines()
                json_start = next((i for i, ln in enumerate(lines) if ln.startswith("[")), None)
                if json_start is None:
                    parse_error = f"duckdb returned no JSON result: {stripped[:300]}"
                else:
                    warning_lines = [ln for ln in lines[:json_start] if ln.strip()]
                    try:
                        rows = json.loads("\n".join(lines[json_start:]))
                    except ValueError as e:
                        parse_error = f"duckdb returned malformed JSON: {e}"
        with self._locked_log() as fh:
            qid = self._next_id(fh)
            tag = qid if proc.returncode == 0 and not parse_error else f"FAILED {qid}"
            fh.seek(0, 2)
            fh.write(f"-- {tag} {stamp} {CONTROL.sub(' ', purpose)}\n{body};\n")
            for w in warning_lines:
                fh.write(f"-- duckdb warning: {safe_cell(w, 300)}\n")
            fh.write("\n")
        if timed_out:
            raise TsqError(f"{qid}: timed out after {timeout}s")
        if proc.returncode != 0:
            raise TsqError(f"{qid} failed: {proc.stderr.strip()[:2000]}")
        if parse_error:
            raise TsqError(f"{qid}: {parse_error}")
        if not raw:
            rows = [{k: _clean(v) for k, v in r.items()} for r in rows]
        return qid, rows

    def has_view(self, name: str) -> bool:
        _, rows = self.query(
            f"SELECT count(*) AS n FROM information_schema.tables WHERE table_name = {quote_literal(name)}",
            f"does view {name} exist", max_rows=None)
        return bool(rows and rows[0]["n"])
