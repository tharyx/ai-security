"""Compare five privacy laws from DATA, not from memory.

The answers come only from fixtures/privacy_laws.json. If a law changes, you edit one
cell in the fixture, the tests tell you which answers moved, and nothing else in the code
changes. That is the same idea as a control catalog: rules as data, reviewed like code.

    EDUCATIONAL, NOT LEGAL ADVICE. The fixture is a simplified summary.

Usage (from this folder):
    python privacy_compare.py                       # all questions
    python privacy_compare.py right_to_portability  # one question
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Callable

FIXTURES = Path(__file__).with_name("fixtures")

Law = dict


def load_laws(path: Path | None = None) -> dict[str, Law]:
    raw = json.loads((path or FIXTURES / "privacy_laws.json").read_text(encoding="utf-8"))
    return {law["id"]: law for law in raw["laws"]}


def _right(name: str) -> Callable[[Law], str]:
    return lambda law: law["rights"][name]


def _val(field: str) -> Callable[[Law], str]:
    return lambda law: law[field]["value"]


# Each question maps a law to "yes", "limited" or "no".
QUESTIONS: dict[str, tuple[str, Callable[[Law], str]]] = {
    "right_to_erasure": ("Which laws give a right to erasure / deletion?", _right("erasure")),
    "right_to_portability": ("Which laws give a right to data portability?", _right("portability")),
    "right_to_correction": ("Which laws give a right to correction?", _right("correction")),
    "automated_decision_rights": ("Which laws give rights about solely automated decisions?",
                                  _right("automated_decisions")),
    "right_to_nominate": ("Which laws let a person nominate someone to act after death or incapacity?",
                          _right("nominate")),
    "requires_dpo": ("Which laws require a DPO or named accountable officer?",
                     lambda law: {"always": "yes", "conditional": "limited", "no": "no"}[law["dpo"]["value"]]),
    "extraterritorial": ("Which laws reach organizations outside their territory?", _val("extraterritorial")),
    "regulator_breach_72h": ("Which laws set a 72-hour clock to the regulator?",
                             lambda law: "yes" if law["breach_regulator_hours"] == 72 else "no"),
    "private_right_of_action": ("Which laws let individuals sue directly?", _val("private_right_of_action")),
    "sensitive_data_category": ("Which laws define a special / sensitive data category?",
                                _val("sensitive_category")),
}


def answer(question: str, laws: dict[str, Law]) -> dict[str, list[str]]:
    """Return {'yes': [...], 'limited': [...], 'no': [...]} with law ids, sorted."""
    _, fn = QUESTIONS[question]
    out: dict[str, list[str]] = {"yes": [], "limited": [], "no": []}
    for law_id, law in laws.items():
        out[fn(law)].append(law_id)
    return {k: sorted(v) for k, v in out.items()}


def strictest_child_age(laws: dict[str, Law]) -> tuple[str, int]:
    aged = [(law["children_age"], law_id) for law_id, law in laws.items() if law["children_age"]]
    age, law_id = max(aged)
    return law_id, age


def table(laws: dict[str, Law], fields: list[str]) -> list[str]:
    """A plain-text comparison table, one row per field."""
    ids = list(laws)
    rows = [(f"{'':<24}" + "".join(f"{i:<12}" for i in ids)).rstrip()]
    for f in fields:
        cells = []
        for i in ids:
            law = laws[i]
            if f in law["rights"]:
                v = law["rights"][f]
            elif f == "dpo":
                v = law["dpo"]["value"]
            elif f == "breach_regulator_hours":
                v = f"{law[f]} h" if law[f] else "ASAP/none"
            elif f == "children_age":
                v = str(law[f]) if law[f] else "-"
            else:
                v = law[f]["value"] if isinstance(law[f], dict) else str(law[f])
            cells.append(f"{v:<12}")
        rows.append(f"{f:<24}" + "".join(cells).rstrip())
    return rows


TABLE_FIELDS = ["access", "correction", "erasure", "portability", "object_or_opt_out",
                "automated_decisions", "nominate", "dpo", "breach_regulator_hours",
                "extraterritorial", "private_right_of_action", "sensitive_category", "children_age"]


def main(argv: list[str]) -> None:
    laws = load_laws()
    qs = argv or list(QUESTIONS)
    for q in qs:
        text, _ = QUESTIONS[q]
        a = answer(q, laws)
        print(f"{text}\n  yes: {', '.join(a['yes']) or '-'}"
              + (f" | limited: {', '.join(a['limited'])}" if a["limited"] else ""))
    if not argv:
        print()
        print("\n".join(table(laws, TABLE_FIELDS)))


if __name__ == "__main__":
    main(sys.argv[1:])
