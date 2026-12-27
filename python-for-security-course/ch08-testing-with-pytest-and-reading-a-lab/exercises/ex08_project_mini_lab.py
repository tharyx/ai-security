"""Chapter 08 mini-project: your own tiny lab, a path traversal pair.

The shape is the same as every repo lab: ATTACKS, a vulnerable function, a secure
function and the tests in test_pysec_ch08.py that prove the three things (the attack
works on the vulnerable code, fails on the secure code, and the honest user still works).
All files are FAKE and live in a temporary folder the test creates.
Only test systems you own or have written permission to test.
Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch08-testing-with-pytest-and-reading-a-lab -k project
"""

from __future__ import annotations

import tempfile
from pathlib import Path

CANARY = "CANARY-PYSEC-TRAVERSAL-0808"

ATTACKS = {
    "dot_dot": "../secret.txt",
    "nested_dot_dot": "public/../../secret.txt",
    "sibling_prefix": "../docs_private/keys.txt",  # beats a naive str.startswith check
}
HONEST = "public/welcome.txt"


def make_lab(root: Path) -> Path:
    """GIVEN: build the FAKE lab under `root` and return the document folder clients may read."""
    root = Path(root)
    docs = root / "docs"
    (docs / "public").mkdir(parents=True)
    (docs / "public" / "welcome.txt").write_text("Welcome to the help desk.\n", encoding="utf-8")
    (root / "secret.txt").write_text(f"db password {CANARY}\n", encoding="utf-8")
    (root / "docs_private").mkdir()
    (root / "docs_private" / "keys.txt").write_text(f"signing key {CANARY}\n", encoding="utf-8")
    return docs


def vulnerable_read(base_dir: Path, name: str) -> str:
    """GIVEN and VULNERABLE: joins the client's name onto the folder and reads whatever that is."""
    return (Path(base_dir) / name).read_text(encoding="utf-8")


def naive_read(base_dir: Path, name: str) -> str:
    """GIVEN and ALSO VULNERABLE: a string prefix check. 'docs_private' starts with 'docs'."""
    target = str((Path(base_dir) / name).resolve())
    if not target.startswith(str(Path(base_dir).resolve())):
        raise PermissionError("outside the document folder")
    return Path(target).read_text(encoding="utf-8")


def secure_read(base_dir: Path, name: str) -> str:
    """Resolve base_dir and (base / name); if the target is not INSIDE base, raise
    PermissionError("outside the document folder"); if it is not a file, raise FileNotFoundError(name);
    otherwise return its text.
    """
    # TODO: base = Path(base_dir).resolve(); target = (base / name).resolve(); target.is_relative_to(base)
    raise NotImplementedError("TODO ex08 project: secure_read")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        docs = make_lab(Path(tmp))
        for label, name in [*ATTACKS.items(), ("honest", HONEST)]:
            results = []
            for fn in (vulnerable_read, naive_read, secure_read):
                try:
                    results.append("LEAK" if CANARY in fn(docs, name) else "ok")
                except (PermissionError, FileNotFoundError, NotImplementedError) as err:
                    results.append(type(err).__name__)
            print(f"{label:15} vulnerable={results[0]:15} naive={results[1]:15} secure={results[2]}")
