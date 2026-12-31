"""Variant analysis: one confirmed bug -> a rule -> a hunt across sibling repos -> a recurrence report.

Teaching model (stdlib only). Every fixture file is PARSED with `ast`; nothing is imported or run.

  derive_rule()        read the fix commit (before/after) and record what changed: the sink, the bad
                       argument shape, the safe shape.
  generalise()         widen the exact rule to the bug CLASS: the whole sink family and every way of
                       building a SQL string (concat, f-string, .format, %), plus one-hop variables.
  self_test()          the rule must flag the BEFORE file and stay quiet on the AFTER file
                       (the same idea as `semgrep --test` with ruleid:/ok: annotations).
  scan_repos()         hunt in sibling repos; honour `# variant-ok: <reason>` and reject empty reasons.
  recurrence_report()  per bug class: confirmed bugs in the window, recurrence, open variants, and the
                       next rung of the ladder  event -> bug -> gate -> secure default -> template.
  to_semgrep()         print the rule as a Semgrep-style YAML sketch (untested: run `semgrep --test`).
"""
import ast
import json
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path

DYNAMIC_SHAPES = ("concat", "fstring", "format", "percent")
SINK_FAMILIES = {"execute": ("execute", "executemany"), "executemany": ("execute", "executemany")}
SUPPRESS_MARK = "# variant-ok:"


@dataclass
class Rule:
    rule_id: str
    bug_class: str
    sinks: tuple
    shapes: tuple
    follow_variables: bool
    derived_from: str
    safe_shape: str = "constant SQL text + bind parameters"


@dataclass
class Finding:
    repo: str
    path: str
    line: int
    function: str
    sink: str
    shape: str
    via_variable: bool
    rule_id: str
    bug_class: str
    suppressed: bool = False
    reason: str = ""
    problems: list = field(default_factory=list)


# ------------------------------------------------------------------ shape of a call argument


def module_constants(tree: ast.Module) -> set:
    """Names assigned a string constant at module level (e.g. TABLE = "orders")."""
    names = set()
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            names.update(t.id for t in node.targets if isinstance(t, ast.Name))
    return names


def is_constant(node: ast.AST, consts: set) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.Name):
        return node.id in consts
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return is_constant(node.left, consts) and is_constant(node.right, consts)
    if isinstance(node, ast.JoinedStr):
        return all(isinstance(v, ast.Constant) for v in node.values)
    if isinstance(node, ast.Tuple):
        return all(is_constant(e, consts) for e in node.elts)
    return False


def shape_of(node: ast.AST, consts: set) -> str:
    """Return 'constant', one of DYNAMIC_SHAPES, or 'unknown' (a name or call we cannot see into)."""
    if is_constant(node, consts):
        return "constant"
    if isinstance(node, ast.JoinedStr):
        return "fstring"
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return "concat"
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        return "percent"
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == "format" and isinstance(node.func.value, ast.Constant)):
        if all(is_constant(a, consts) for a in node.args) and not node.keywords:
            return "constant"
        return "format"
    return "unknown"


def _assignments(func: ast.AST) -> list:
    """(line, name, value) for simple `name = value` statements inside one function, in source order."""
    out = []
    for node in ast.walk(func):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            out.append((node.lineno, node.targets[0].id, node.value))
    return sorted(out, key=lambda a: a[0])


def _sink_calls(func: ast.AST, sinks: tuple) -> list:
    return sorted((n for n in ast.walk(func) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                   and n.func.attr in sinks and n.args), key=lambda n: n.lineno)


def classify_call(call: ast.Call, func: ast.AST, consts: set, follow_variables: bool) -> tuple:
    """(shape, via_variable) of the first argument of a sink call."""
    arg = call.args[0]
    if isinstance(arg, ast.Name) and arg.id not in consts and follow_variables:
        earlier = [v for line, name, v in _assignments(func) if name == arg.id and line < call.lineno]
        if earlier:
            return shape_of(earlier[-1], consts), True
    return shape_of(arg, consts), False


def _functions(tree: ast.AST) -> list:
    return [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]


# ------------------------------------------------------------------ 1. derive the rule from the fix


def derive_rule(before_src: str, after_src: str, rule_id: str, bug_class: str, derived_from: str) -> Rule:
    """Compare the sink calls of each function before and after the fix.

    A call whose first argument went from a dynamic shape to a constant (with parameters added)
    tells us the sink and the bad shape. This is the EXACT rule: what the fixed line looked like.
    """
    before, after = ast.parse(before_src), ast.parse(after_src)
    cb, ca = module_constants(before), module_constants(after)
    after_funcs = {f.name: f for f in _functions(after)}
    for fb in _functions(before):
        fa = after_funcs.get(fb.name)
        if fa is None:
            continue
        calls_a = {c.func.attr: c for c in _sink_calls(fa, tuple(SINK_FAMILIES))}
        for c in _sink_calls(fb, tuple(SINK_FAMILIES)):
            shape, _ = classify_call(c, fb, cb, follow_variables=True)
            other = calls_a.get(c.func.attr)
            if shape in DYNAMIC_SHAPES and other is not None:
                fixed_shape, _ = classify_call(other, fa, ca, follow_variables=True)
                if fixed_shape == "constant" and len(other.args) >= 2:
                    return Rule(rule_id, bug_class, (c.func.attr,), (shape,), False, derived_from)
    raise ValueError("no sink call changed from a dynamic string to a constant with parameters")


def generalise(rule: Rule) -> Rule:
    """From the instance to the class: the whole sink family, every string-building shape, one-hop variables."""
    sinks = tuple(sorted({s for k in rule.sinks for s in SINK_FAMILIES.get(k, (k,))}))
    return Rule(rule.rule_id, rule.bug_class, sinks, DYNAMIC_SHAPES, True, rule.derived_from, rule.safe_shape)


# ------------------------------------------------------------------ 2. scan


def scan_source(rule: Rule, source: str, repo: str = "", path: str = "") -> list:
    tree = ast.parse(source)
    lines = source.splitlines()
    consts = module_constants(tree)
    found = []
    for func in _functions(tree):
        for call in _sink_calls(func, rule.sinks):
            shape, via = classify_call(call, func, consts, rule.follow_variables)
            if shape not in rule.shapes:
                continue
            f = Finding(repo, path, call.lineno, func.name, call.func.attr, shape, via, rule.rule_id, rule.bug_class)
            span = lines[call.lineno - 1:(call.end_lineno or call.lineno)]
            marks = [ln.split(SUPPRESS_MARK, 1)[1].strip() for ln in span if SUPPRESS_MARK in ln]
            if marks:
                if marks[0]:
                    f.suppressed, f.reason = True, marks[0]
                else:
                    f.problems.append("suppression has no reason: still counted as open")
            found.append(f)
    return found


def scan_repos(rule: Rule, root: Path) -> list:
    """Scan every *.py file under root/<repo>/ (parse only)."""
    out = []
    for repo_dir in sorted(p for p in Path(root).iterdir() if p.is_dir()):
        for file in sorted(repo_dir.rglob("*.py")):
            rel = file.relative_to(repo_dir).as_posix()
            out.extend(scan_source(rule, file.read_text(encoding="utf-8"), repo_dir.name, rel))
    return sorted(out, key=lambda f: (f.repo, f.path, f.line))


def open_findings(findings: list) -> list:
    return [f for f in findings if not f.suppressed]


def self_test(rule: Rule, before_src: str, after_src: str) -> dict:
    """A rule that cannot fail proves nothing: it must flag the bug and accept the fix."""
    flags_before = bool(scan_source(rule, before_src))
    quiet_after = not scan_source(rule, after_src)
    return {"flags_before": flags_before, "quiet_after": quiet_after, "passed": flags_before and quiet_after}


# ------------------------------------------------------------------ 3. recurrence by bug class


def load_json(path: Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def recurrence_report(history: dict, controls: dict, findings: list, today: date, window_days: int = 365) -> list:
    """One row per bug class, most urgent first.

    recurred      : the class was confirmed more than once in the window (a fix of one bug did not fix the class)
    same_repo     : the same repo had the class twice (the strongest signal that only the line was fixed)
    open_variants : unsuppressed findings from today's hunt for this class
    next_rung     : first missing rung of event -> bug -> gate -> secure_default -> template
    """
    start = today - timedelta(days=window_days)
    ladder = controls["ladder"]
    rows = {}
    for bug in history["confirmed_bugs"]:
        d = date.fromisoformat(bug["date"])
        if not (start <= d <= today):
            continue
        r = rows.setdefault(bug["bug_class"], {"bug_class": bug["bug_class"], "confirmed": 0, "repos": []})
        r["confirmed"] += 1
        r["repos"].append(bug["repo"])
    for f in open_findings(findings):
        rows.setdefault(f.bug_class, {"bug_class": f.bug_class, "confirmed": 0, "repos": []})
    out = []
    for cls, r in rows.items():
        have = controls["classes"].get(cls, {})
        missing = [rung for rung in ladder if not have.get(rung, False)]
        variants = [f for f in open_findings(findings) if f.bug_class == cls]
        out.append({
            "bug_class": cls,
            "confirmed": r["confirmed"],
            "recurred": r["confirmed"] >= 2,
            "same_repo": len(r["repos"]) != len(set(r["repos"])),
            "open_variants": len(variants),
            "variant_repos": sorted({f.repo for f in variants}),
            "next_rung": missing[0] if missing else "done: keep measuring",
        })
    return sorted(out, key=lambda r: (-r["recurred"], -r["open_variants"], -r["confirmed"], r["bug_class"]))


def format_report(rows: list) -> str:
    head = f"{'bug class':32} {'confirmed':>9} {'recurred':>8} {'open variants':>13}  next rung"
    lines = [head, "-" * len(head)]
    for r in rows:
        rec = "yes" + ("*" if r["same_repo"] else "") if r["recurred"] else "no"
        lines.append(f"{r['bug_class']:32} {r['confirmed']:>9} {rec:>8} {r['open_variants']:>13}  {r['next_rung']}")
    lines.append("* = the same repo had this class twice in the window")
    return "\n".join(lines)


# ------------------------------------------------------------------ 4. export as a Semgrep-style sketch


def to_semgrep(rule: Rule) -> str:
    """A Semgrep-style rule for the same class. A SKETCH: test it with `semgrep --test` before use."""
    shape_patterns = {
        "concat": '$CUR.{sink}("..." + $X, ...)',
        "fstring": '$CUR.{sink}(f"...", ...)',
        "format": '$CUR.{sink}("...".format(...), ...)',
        "percent": '$CUR.{sink}("..." % $X, ...)',
    }
    out = ["rules:", f"  - id: {rule.rule_id}", "    languages: [python]", "    severity: ERROR",
           f"    message: SQL text built from a value ({rule.bug_class}); use {rule.safe_shape}.",
           f'    metadata: {{bug_class: "{rule.bug_class}", derived_from: "{rule.derived_from}"}}',
           "    pattern-either:"]
    for sink in rule.sinks:
        for shape in rule.shapes:
            out.append("      - pattern: " + shape_patterns[shape].format(sink=sink))
    if rule.follow_variables:
        out.append("    # one-hop variables (q = '...' + x; cur.execute(q)) need patterns with `$Q = ...` or taint mode")
    return "\n".join(out)
