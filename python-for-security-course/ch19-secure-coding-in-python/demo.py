"""Chapter 19 demo: each vulnerability, its impact, the fix; then bandit-lite over the samples.

    python python-for-security-course/ch19-secure-coding-in-python/demo.py
"""

import importlib.util
import inspect
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location(f"pysec_ch19_demo_{name}", HERE / "solutions" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod


ex01, ex02, ex03 = load("ex01_fix_vulnerable"), load("ex02_safe_path_join"), load("ex03_safe_deserialise")
ex04, ex05 = load("ex04_ast_checks"), load("ex05_bandit_lite")


def attempt(fn, *args):
    try:
        return repr(fn(*args))
    except Exception as e:  # demo only: show the exception type
        return f"{type(e).__name__}: {e}"


print("== 1. eval vs AST calculator ==")
print("vulnerable:", attempt(ex01.vulnerable_calc, "__import__('math').pi"))
print("secure    :", attempt(ex01.secure_calc, "__import__('math').pi"))
print("secure    :", attempt(ex01.secure_calc, "(2 + 3) * -4"))

print("\n== 2. shell=True vs argument list ==")
print("vulnerable:", ex01.vulnerable_greet("ann & echo PWNED").split())
print("secure    :", ex01.secure_greet("ann & echo PWNED").split())

print("\n== 3. str.format on a user template ==")
evil = "{user.__init__.__globals__[SECRET_KEY]}"
print("vulnerable leaks SECRET_KEY:", ex01.vulnerable_render(evil, ex01.User("ann")) == ex01.SECRET_KEY)
print("secure    :", ex01.secure_render("Hi $name " + evil, ex01.User("ann")))

print("\n== 4. random seeded by time vs secrets ==")
print("same token twice for the same second:", ex01.vulnerable_reset_token(1767225600) == ex01.vulnerable_reset_token(1767225600))
print("secrets tokens differ:", ex01.secure_reset_token() != ex01.secure_reset_token())

print("\n== 5. assert as an access check, under python -O ==")
ns = {"DELETED": [], "User": ex01.User}
exec(compile(inspect.getsource(ex01.vulnerable_delete_user), "x", "exec", optimize=2), ns)
ns["vulnerable_delete_user"](ex01.User("ivan", "user"), "bob")
print("intern deleted:", ns["DELETED"])

print("\n== 6. path traversal ==")
with tempfile.TemporaryDirectory() as d:
    for name in ["q1.txt", "../secret.txt", "/etc/passwd", "C:/Windows/win.ini"]:
        print(f"{name:20} -> {attempt(lambda n: ex02.safe_join(d, n).name, name)}")

print("\n== 7. pickle vs JSON + schema ==")
blob = ex03.canary_pickle()
ex03.vulnerable_load_session(blob)
print("canary after pickle.loads:", ex03.CANARY_HITS)
print("load_session(same bytes) :", attempt(ex03.load_session, blob))

print("\n== 8. AST checks ==")
print("eval/exec lines:", ex04.find_eval_exec("x = 1\neval(x)\nexec(x)\n"))

print("\n== 9. bandit-lite over data/samples ==")
findings, n = ex05.scan_path(HERE / "data" / "samples")
print(ex05.to_text(findings, n), end="")
print("exit code with --fail-on high:", ex05.exit_code(findings, "high"))
