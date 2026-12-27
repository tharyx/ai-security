"""Chapter 15, exercise 2 (SOLUTION): find string-built SQL in Python source with the ast module.

The scanner reads code, it never runs it. It flags a call such as cursor.execute(...) when
the SQL argument is built from pieces:

    f-string        execute(f"... WHERE id = {x}")
    concatenation   execute("... WHERE id = " + x)      and   sql += x
    percent-format  execute("... WHERE id = '%s'" % x)
    format          execute("... WHERE id = {}".format(x))
    variable        sql = <one of the above>; ...; execute(sql)

A "# reviewed:" comment on the call, or on the assignment that built the variable, skips it:
a human looked and recorded why it is safe (for example an allowlisted ORDER BY column).
A scanner flags; a reviewer decides.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch15-databases-for-dbas -k ex02
"""

import ast
from dataclasses import dataclass
from pathlib import Path

SQL_METHODS = {"execute", "executemany", "executescript", "read_sql", "raw"}
SUPPRESS_MARK = "# reviewed:"


@dataclass
class SqlFinding:
    file: str
    line: int
    kind: str   # f-string | concatenation | percent-format | format | variable:<name>
    code: str   # the first line of the call, stripped


def _is_text(node: ast.AST) -> bool:
    """True for a string literal or an f-string."""
    return (isinstance(node, ast.Constant) and isinstance(node.value, str)) or isinstance(node, ast.JoinedStr)


def classify(node: ast.AST, tainted: dict[str, str]) -> str | None:
    """Return how an SQL expression was built from pieces, or None if it looks static."""
    if isinstance(node, ast.JoinedStr) and any(isinstance(v, ast.FormattedValue) for v in node.values):
        return "f-string"
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        if _is_text(node.left) or _is_text(node.right) or classify(node.left, tainted) or classify(node.right, tainted):
            return "concatenation"
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod) and _is_text(node.left):
        return "percent-format"
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == "format" and _is_text(node.func.value)):
        return "format"
    if isinstance(node, ast.Name) and node.id in tainted:
        return f"variable:{node.id}"
    return None


def scan_source(source: str, filename: str = "<string>") -> list[SqlFinding]:
    """Return findings sorted by line number."""
    tree = ast.parse(source, filename=filename)
    lines = source.splitlines()

    def reviewed(node: ast.AST) -> bool:
        """True if any source line of the node carries the review mark."""
        span = lines[node.lineno - 1:(node.end_lineno or node.lineno)]
        return any(SUPPRESS_MARK in text for text in span)

    # Pass 1: remember names that were assigned string-built SQL (module-wide, simple on purpose).
    tainted: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if reviewed(node):
                continue
            kind = classify(node.value, tainted)
            if kind:
                tainted[node.targets[0].id] = kind
        elif (isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Add)
              and isinstance(node.target, ast.Name) and not reviewed(node)):
            tainted[node.target.id] = "concatenation"

    # Pass 2: look at every .execute(...)-style call.
    findings = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in SQL_METHODS and node.args):
            continue
        kind = classify(node.args[0], tainted)
        if not kind or reviewed(node):
            continue
        findings.append(SqlFinding(filename, node.lineno, kind, lines[node.lineno - 1].strip()))
    return sorted(findings, key=lambda f: f.line)


def scan_folder(folder: str | Path) -> list[SqlFinding]:
    """Scan every *.py file under folder (sorted), reporting paths relative to folder."""
    folder = Path(folder)
    results = []
    for path in sorted(folder.rglob("*.py")):
        rel = path.relative_to(folder).as_posix()
        results.extend(scan_source(path.read_text(encoding="utf-8"), rel))
    return results


if __name__ == "__main__":
    sample = Path(__file__).resolve().parent.parent / "data" / "sample_code"
    for f in scan_folder(sample):
        print(f"{f.file}:{f.line}  {f.kind:<18} {f.code}")
