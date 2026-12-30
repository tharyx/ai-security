"""Review an AI-written KQL query and its conclusion before you accept it (lesson 08).

An AI triage skill hands you three things: a conclusion ("no sign-ins from that IP"), the
KQL it says it ran, and the incident window. This module checks the query against a FAKE
catalog of the workspace (which tables exist, which are ingested, their columns, how far
back an interactive query sees them) and against the claim, and flags:

  UNKNOWN_TABLE            table not in the workspace (KQL names are case-sensitive)
  UNKNOWN_COLUMN           column not in that table (invented or from another table)
  NO_TIME_FILTER           no time filter in the query: the window is whatever the tool used
  WINDOW_MISSES_INCIDENT   the query window does not cover the incident window
  OUTSIDE_RETENTION        the incident is older than an interactive query can see
  INGESTION_DELAY          the query ran before late data for that table could arrive
  INTERACTIVE_ONLY         "no sign-ins" from SigninLogs alone (non-interactive missed)
  MISSING_SOURCE           a table the claim depends on was never queried
  CASE_SENSITIVE_FILTER    identity compared with == / in (exact case) instead of =~ / in~
  TAKE_BEFORE_CONCLUSION   take / limit / top cut the rows before a count or "none"
  NOT_INGESTED             a queried or needed table holds no data in this workspace
  ASIM_COVERAGE            an ASIM parser was used for "none": check which sources it unions

This is a teaching checker with a small KQL reader (sources, pipes, joins, unions, let),
not a KQL parser. In a real tenant, re-run the query yourself and use `getschema`.

Vulnerable baseline: ``accept_as_is`` copies the AI's conclusion into the case notes.
Checked: ``review`` returns findings and a verdict.

Run:  python cybersecurity-track/06-siem-sentinel-splunk/lab/kql_review.py [--case C02] [--strict]
"""

import argparse
import difflib
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
CATALOG_FILE = HERE / "fixtures" / "kql_review_catalog.json"
CASES_FILE = HERE / "fixtures" / "kql_review_cases.json"

TIME_COLUMNS = {"TimeGenerated", "Timestamp"}
STANDARD_COLUMNS = {"Type", "TenantId", "SourceSystem", "_ResourceId", "_TimeReceived",
                    "_BilledSize", "_IsBillable", "_SubscriptionId"}
TRUNCATING = {"take", "limit", "top", "sample"}
UNIT = {"d": "days", "h": "hours", "m": "minutes", "s": "seconds"}
ASIM_PREFIXES = ("_Im_", "_ASim_", "im", "ASim", "vim")
ERROR, WARN = "ERROR", "WARN"


@dataclass
class Finding:
    code: str
    severity: str
    query: int          # 1-based query number; 0 = about the report as a whole
    message: str


@dataclass
class Pipeline:
    sources: list                       # table / function names read by this pipeline
    stages: list                        # stage texts after the first "|"
    asim_args: str = ""
    children: list = field(default_factory=list)   # join / union sub-queries


@dataclass
class Review:
    case_id: str
    claim: str
    findings: list
    verdict: str

    def codes(self):
        return [f.code for f in self.findings]

    def errors(self):
        return [f for f in self.findings if f.severity == ERROR]


# ----------------------------------------------------------------- loading

def load_catalog(path=CATALOG_FILE):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load_cases(path=CASES_FILE):
    return json.loads(Path(path).read_text(encoding="utf-8"))["cases"]


def parse_time(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(timezone.utc)


# ----------------------------------------------------------------- tiny KQL reader

def strip_strings_and_comments(query):
    """Return (code, literals): string literals become "" and // comments are removed."""
    out, literals, i, n = [], [], 0, len(query)
    while i < n:
        c = query[i]
        if c == "/" and query[i:i + 2] == "//":
            while i < n and query[i] != "\n":
                i += 1
            continue
        if c in "\"'":
            j, buf = i + 1, []
            while j < n and query[j] != c:
                if query[j] == "\\" and j + 1 < n:
                    buf.append(query[j + 1])
                    j += 2
                    continue
                buf.append(query[j])
                j += 1
            literals.append("".join(buf))
            out.append('""')
            i = j + 1
            continue
        out.append(c)
        i += 1
    return "".join(out), literals


def split_top(text, sep):
    """Split on `sep` outside parentheses and brackets."""
    parts, depth, cur = [], 0, []
    for ch in text:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == sep and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return [p.strip() for p in parts]


def _paren_body(text, start):
    """Text inside the parenthesis that opens at text[start]."""
    depth = 0
    for k in range(start, len(text)):
        if text[k] == "(":
            depth += 1
        elif text[k] == ")":
            depth -= 1
            if depth == 0:
                return text[start + 1:k]
    return text[start + 1:]


def parse_lets(code):
    """let statements: names, and those whose value is a plain timespan (let Window = 1d)."""
    names, spans = set(), {}
    for stmt in split_top(code, ";"):
        m = re.match(r"let\s+([A-Za-z_]\w*)\s*=\s*(.+)$", stmt, re.S)
        if m:
            names.add(m.group(1))
            ts = re.fullmatch(r"(\d+)([dhms])", m.group(2).strip())
            if ts:
                spans[m.group(1)] = timedelta(**{UNIT[ts.group(2)]: int(ts.group(1))})
    return names, spans


def parse_pipeline(text):
    """One pipeline: `<source> | stage | stage`. Join and union sub-queries are nested Pipelines."""
    segs = split_top(text, "|")
    head, stages = segs[0], segs[1:]
    sub = []
    sources = []
    hm = re.match(r"union\b(.*)$", head, re.S)
    if hm:
        body = re.sub(r"\b(withsource|kind|isfuzzy)\s*=\s*\w+", "", hm.group(1))
        for item in split_top(body, ","):
            if item.startswith("("):
                sub.append(parse_pipeline(_paren_body(item, 0)))
            elif re.fullmatch(r"[A-Za-z_]\w*\*?", item):
                sources.append(item)
    else:
        fm = re.match(r"([A-Za-z_]\w*)\s*(\()?", head)
        if fm:
            sources.append(fm.group(1))
    pipe = Pipeline(sources=sources, stages=stages, children=sub)
    if re.match(r"[A-Za-z_]\w*\s*\(", head) and head.startswith(ASIM_PREFIXES):
        pipe.asim_args = _paren_body(head, head.index("("))
    for st in stages:
        if st.startswith("join") or st.startswith("lookup") or st.startswith("union"):
            k = st.find("(")
            if k >= 0:
                pipe.children.append(parse_pipeline(_paren_body(st, k)))
            um = re.match(r"union\s+(.*)$", st, re.S)
            if um and k < 0:
                for item in split_top(um.group(1), ","):
                    if re.fullmatch(r"[A-Za-z_]\w*", item):
                        pipe.children.append(Pipeline(sources=[item], stages=[]))
    return pipe


def parse_query(query):
    """Return (pipelines, let_names, let_spans, code, literals) for a multi-statement query."""
    code, literals = strip_strings_and_comments(query)
    let_names, let_spans = parse_lets(code)
    pipelines = []
    for stmt in split_top(code, ";"):
        if not stmt:
            continue
        m = re.match(r"let\s+[A-Za-z_]\w*\s*=\s*(.+)$", stmt, re.S)
        body = m.group(1) if m else stmt
        if re.fullmatch(r"\d+[dhms]", body.strip()) or body.strip().startswith(("dynamic(", "datetime(")):
            continue
        pipelines.append(parse_pipeline(body))
    return pipelines, let_names, let_spans, code, literals


def all_pipelines(pipelines):
    for p in pipelines:
        yield p
        yield from all_pipelines(p.children)


# ----------------------------------------------------------------- column checks

DEF_RE = re.compile(r"(?:^|,|\bby\b|\bextend\b|\bsummarize\b|\bproject\b)\s*([A-Za-z_]\w*)\s*=(?!=|~)")
IDENT_RE = re.compile(r"(?<![\w.$])([A-Z_][A-Za-z0-9_]*)\b(?!\s*\()")


def _identifiers(text):
    text = re.sub(r"\$(left|right)\.", "", text)
    return [m.group(1) for m in IDENT_RE.finditer(text) if not re.match(r"_+$", m.group(1))]


def check_columns(pipe, tables, let_names, qn):
    """Walk the stages; flag identifiers that are not columns of the source tables or defined."""
    findings = []
    known = set()
    for src in pipe.sources:
        if src not in tables:
            return findings                     # unknown source: column check impossible
        known |= set(tables[src]["columns"])
    for child in pipe.children:
        for src in child.sources:
            if src in tables:
                known |= set(tables[src]["columns"])
    if not pipe.sources:
        return findings
    known |= STANDARD_COLUMNS | let_names
    for st in pipe.stages:
        op = st.split(None, 1)[0] if st.split() else ""
        if op in ("getschema", "parse", "evaluate", "mv-apply", "invoke"):
            return findings
        body = st
        if op in ("join", "lookup", "union"):
            k = st.find("(")
            body = st[:k] + st[st.rfind(")") + 1:] if k >= 0 else st
            body = re.sub(r"^(join|lookup)\s+(kind\s*=\s*\w+)?", "", body)
        defined = set(DEF_RE.findall(" " + body))
        for name in _identifiers(body):
            if name in known or name in defined:
                continue
            hint = difflib.get_close_matches(name, sorted(known), n=1, cutoff=0.6)
            similar = [c for c in known if c.lower() == name.lower()]
            tip = f" (exists as {similar[0]}: names are case-sensitive)" if similar else (
                f" (did you mean {hint[0]}?)" if hint else "")
            findings.append(Finding("UNKNOWN_COLUMN", ERROR, qn,
                                    f"column {name} is not in {', '.join(pipe.sources)}{tip}"))
            known.add(name)                     # report each name once
        if op == "summarize":
            by = body.split(" by ", 1)
            keep = set(defined)
            if len(by) == 2:
                keep |= set(_identifiers(by[1]))
            known = keep | STANDARD_COLUMNS | let_names
        elif op == "project":
            known = set(_identifiers(body)) | defined | let_names
        else:
            known |= defined
    return findings


# ----------------------------------------------------------------- time window

def _bound(expr, ran_at, spans):
    expr = expr.strip()
    m = re.match(r"ago\(\s*(\d+)([dhms])\s*\)", expr)
    if m:
        return ran_at - timedelta(**{UNIT[m.group(2)]: int(m.group(1))})
    m = re.match(r"ago\(\s*([A-Za-z_]\w*)\s*\)", expr)
    if m and m.group(1) in spans:
        return ran_at - spans[m.group(1)]
    m = re.match(r"datetime\(\s*([0-9T:\-\.Z ]+)\)", expr)
    if m:
        return parse_time(m.group(1).strip())
    if expr.startswith("now()"):
        return ran_at
    return None


def query_window(pipe, tables, ran_at, spans):
    """(start, end) of the time filter on this pipeline, or None if it has no time filter."""
    start = end = None
    found = False
    args = pipe.asim_args
    if args:
        for name, val in re.findall(r"(starttime|endtime)\s*=\s*([^,]+(?:\([^)]*\))?)", args):
            b = _bound(val, ran_at, spans)
            found = True
            if name == "starttime":
                start = b
            else:
                end = b
    tcols = set(TIME_COLUMNS)
    for src in pipe.sources:
        if src in tables:
            tcols.add(tables[src]["time_column"])
    for st in pipe.stages:
        if not st.startswith("where"):
            continue
        for col in tcols:
            m = re.search(rf"\b{col}\s+between\s*\(\s*(.+?)\s*\.\.\s*(.+?)\s*\)\s*(?:$|and|or|\|)", st + " ")
            if m:
                found = True
                start, end = _bound(m.group(1), ran_at, spans), _bound(m.group(2), ran_at, spans)
                continue
            for opx, val in re.findall(rf"\b{col}\s*(>=|>|<=|<)\s*((?:ago|datetime)\([^)]*\)|now\(\))", st):
                found = True
                b = _bound(val, ran_at, spans)
                if opx.startswith(">"):
                    start = b
                else:
                    end = b
    if not found:
        return None
    return (start, end or ran_at)


# ----------------------------------------------------------------- the review

def _fmt(t):
    return t.strftime("%Y-%m-%d %H:%M") if t else "?"


def accept_as_is(case):
    """VULNERABLE: what happens when the AI report is pasted into the case without a check."""
    return f"ACCEPTED: {case['claim']['text']}"


def review(case, catalog):
    tables = catalog["tables"]
    claim = case["claim"]
    kind = claim["kind"]                        # absent | count | present
    conclusive = kind in ("absent", "count")    # claims that need complete data
    sev = ERROR if conclusive else WARN
    inc_start, inc_end = parse_time(case["incident"]["start"]), parse_time(case["incident"]["end"])
    ran_at = parse_time(case["ran_at"])
    findings = []
    queried = set()
    used_asim = False

    for qn, query in enumerate(case["queries"], start=1):
        pipelines, let_names, spans, code, literals = parse_query(query)
        for pipe in all_pipelines(pipelines):
            for src in pipe.sources:
                if src in let_names:
                    continue
                if src.startswith(ASIM_PREFIXES) and src not in tables:
                    used_asim = True
                    continue
                if src not in tables:
                    same = [t for t in tables if t.lower() == src.lower()]
                    close = difflib.get_close_matches(src, list(tables), n=1, cutoff=0.8)
                    tip = (f" (the table is {same[0]}: KQL names are case-sensitive)" if same else
                           f" (did you mean {close[0]}?)" if close else "")
                    findings.append(Finding("UNKNOWN_TABLE", ERROR, qn,
                                            f"table {src} does not exist in this workspace{tip}; "
                                            "a failed query is not 'no results'"))
                    continue
                queried.add(src)
                t = tables[src]
                if not t["ingested"]:
                    extra = f"; use {t['replaced_by']}" if t.get("replaced_by") else ""
                    findings.append(Finding("NOT_INGESTED", sev, qn,
                                            f"{src} holds no data here ({t.get('note', 'not connected')}){extra}: "
                                            "zero rows prove nothing"))
                days = t["queryable_days"]
                if inc_start < ran_at - timedelta(days=days):
                    findings.append(Finding("OUTSIDE_RETENTION", sev, qn,
                                            f"incident starts {_fmt(inc_start)} but an interactive query sees "
                                            f"only {days} days of {src}: older rows need a search job or the data lake"))
                delay = timedelta(minutes=t.get("typical_delay_minutes", 0))
                if ran_at - inc_end < delay:
                    findings.append(Finding("INGESTION_DELAY", sev, qn,
                                            f"query ran {_fmt(ran_at)}, only {int((ran_at - inc_end).total_seconds() // 60)} min "
                                            f"after the incident ended; {src} data can arrive up to "
                                            f"{t['typical_delay_minutes']} min late: re-run later"))
            findings += check_columns(pipe, tables, let_names, qn)
            if not pipe.sources or all(s in let_names for s in pipe.sources):
                continue
            window = query_window(pipe, tables, ran_at, spans)
            if window is None:
                findings.append(Finding("NO_TIME_FILTER", sev, qn,
                                        f"no time filter on {', '.join(pipe.sources)}: the window is whatever the "
                                        "tool defaulted to; write it in the query and in the report"))
            else:
                w_start, w_end = window
                if (w_start and w_start > inc_start) or (w_end and w_end < inc_end):
                    findings.append(Finding("WINDOW_MISSES_INCIDENT", sev, qn,
                                            f"query window {_fmt(w_start)} to {_fmt(w_end)} does not cover the "
                                            f"incident {_fmt(inc_start)} to {_fmt(inc_end)}"))
            for st in pipe.stages:
                op = st.split(None, 1)[0] if st.split() else ""
                if op in TRUNCATING and conclusive:
                    findings.append(Finding("TAKE_BEFORE_CONCLUSION", ERROR, qn,
                                            f"'{st.strip()}' cuts the rows (and take picks arbitrary ones); a '{kind}' "
                                            "claim needs all rows: use summarize/count without take"))
        # identity filters with exact case: run on the original text (literals kept)
        for col, rhs in re.findall(r"\b([A-Za-z_]\w*)\s*(?:==|\bin\b)\s*(\"[^\"]*\"|\([^)]*\))", query):
            if col in catalog["identity_columns"] and re.search(r"[A-Za-z]", rhs):
                findings.append(Finding("CASE_SENSITIVE_FILTER", sev, qn,
                                        f"{col} compared with exact case ({rhs.strip()}); "
                                        "the same UPN can appear in different case in different rows and tables: use =~ or in~"))

    if kind == "absent":
        req = catalog["requirements"].get(claim["subject"])
        if req:
            for group in req["groups"]:
                if used_asim:
                    break
                if queried & set(group):
                    continue
                if not any(tables.get(g, {}).get("ingested") for g in group):
                    findings.append(Finding("NOT_INGESTED", ERROR, 0,
                                            f"this claim needs {' or '.join(group)}, which this workspace does "
                                            "not collect: the answer is 'unknown', not 'none'"))
                    continue
                code = ("INTERACTIVE_ONLY" if group == ["AADNonInteractiveUserSignInLogs"]
                        and "SigninLogs" in queried else "MISSING_SOURCE")
                findings.append(Finding(code, ERROR, 0,
                                        f"never queried {' or '.join(group)}: {req['why']}"))
        if used_asim:
            findings.append(Finding("ASIM_COVERAGE", WARN, 0,
                                    "an ASIM parser unions many sources: confirm the parsers for the sources this "
                                    "claim needs are enabled before saying 'none'"))

    errors = [f for f in findings if f.severity == ERROR]
    if not errors:
        verdict = "ACCEPT (re-run it yourself once; keep the query in the case)"
    elif conclusive:
        verdict = "NOT SUPPORTED: fix the query and re-run before this goes in the case"
    else:
        verdict = "RE-RUN: the evidence may be real but this query cannot show it"
    return Review(case["id"], claim["text"], findings, verdict)


def review_query(query, kind, subject, start, end, ran_at, catalog=None, case_id="ad-hoc"):
    """Review one query you wrote (or pasted from the AI) without editing the fixtures."""
    case = {"id": case_id, "incident": {"start": start, "end": end}, "ran_at": ran_at,
            "claim": {"kind": kind, "subject": subject, "text": f"{kind} ({subject})"},
            "queries": [query]}
    return review(case, catalog or load_catalog())


# ----------------------------------------------------------------- CLI

def render(reviews, cases, detail=True):
    lines = [f"{'case':<26} {'AI claim kind':<13} {'as-is':<9} checked"]
    for rv, case in zip(reviews, cases):
        short = "ACCEPT" if not rv.errors() else ("NOT SUPPORTED" if case["claim"]["kind"] != "present" else "RE-RUN")
        lines.append(f"{rv.case_id:<26} {case['claim']['kind']:<13} {'ACCEPTED':<9} "
                     f"{short:<14} {', '.join(sorted(set(rv.codes()))) or '-'}")
    if detail:
        for rv in reviews:
            lines.append("")
            lines.append(f"== {rv.case_id}: {rv.claim}")
            for f in rv.findings:
                where = f"Q{f.query}" if f.query else "report"
                lines.append(f"  {f.severity:<5} {f.code:<23} {where:<6} {f.message}")
            lines.append(f"  verdict: {rv.verdict}")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--case", help="only cases whose id starts with this, e.g. C02")
    ap.add_argument("--strict", action="store_true", help="exit 1 if any case is not ACCEPT")
    ap.add_argument("--summary", action="store_true", help="table only")
    args = ap.parse_args(argv)
    catalog = load_catalog()
    cases = [c for c in load_cases() if not args.case or c["id"].startswith(args.case)]
    reviews = [review(c, catalog) for c in cases]
    print(f"workspace catalog: {catalog['workspace']} | {len(cases)} AI reports")
    print(render(reviews, cases, detail=not args.summary))
    if args.strict and any(rv.errors() for rv in reviews):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
