"""Chapter 15, exercise 2: find string-built SQL in Python source with the ast module.

The scanner reads code, it never runs it. It flags a call such as cursor.execute(...) when
the SQL argument is built from pieces:

    f-string        execute(f"... WHERE id = {x}")
    concatenation   execute("... WHERE id = " + x)      and   sql += x
    percent-format  execute("... WHERE id = '%s'" % x)
    format          execute("... WHERE id = {}".format(x))
    variable        sql = <one of the above>; ...; execute(sql)

A "# reviewed:" comment on the call, or on the assignment that built the variable, skips it:
a human looked and recorded why it is safe. A scanner flags; a reviewer decides.

Tip: print(ast.dump(ast.parse('conn.execute(f"x {y}")'), indent=2)) shows the node types.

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
    """GIVEN: True for a string literal or an f-string."""
    return (isinstance(node, ast.Constant) and isinstance(node.value, str)) or isinstance(node, ast.JoinedStr)


def classify(node: ast.AST, tainted: dict[str, str]) -> str | None:
    """Return how an SQL expression was built from pieces, or None if it looks static."""
    # TODO: ast.JoinedStr containing an ast.FormattedValue        -> "f-string"
    # TODO: ast.BinOp with ast.Add and a text (or classified) side -> "concatenation"
    # TODO: ast.BinOp with ast.Mod and text on the left            -> "percent-format"
    # TODO: ast.Call whose func is ast.Attribute "format" on text  -> "format"
    # TODO: ast.Name whose id is in tainted                        -> f"variable:{node.id}"
    raise NotImplementedError("TODO ex02: classify")


def scan_source(source: str, filename: str = "<string>") -> list[SqlFinding]:
    """Return findings sorted by line number."""
    # TODO: tree = ast.parse(source); lines = source.splitlines()
    # TODO: a helper reviewed(node): SUPPRESS_MARK in any of lines[node.lineno - 1 : node.end_lineno]
    # TODO: pass 1 over ast.walk(tree): ast.Assign to one Name -> tainted[name] = classify(value)
    #                                   ast.AugAssign with Add  -> tainted[name] = "concatenation"
    #       (skip reviewed assignments)
    # TODO: pass 2: ast.Call with func ast.Attribute in SQL_METHODS and at least one arg;
    #       kind = classify(args[0]); skip if None or reviewed(call)
    #       code = the call's first source line, stripped
    raise NotImplementedError("TODO ex02: scan_source")


def scan_folder(folder: str | Path) -> list[SqlFinding]:
    """Scan every *.py file under folder (sorted), reporting paths relative to folder (posix style)."""
    raise NotImplementedError("TODO ex02: scan_folder")


if __name__ == "__main__":
    sample = Path(__file__).resolve().parent.parent / "data" / "sample_code"
    for f in scan_folder(sample):
        print(f"{f.file}:{f.line}  {f.kind:<18} {f.code}")
