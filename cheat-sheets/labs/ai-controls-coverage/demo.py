"""Demo: map three FAKE companies' AI security tools to the 14 enterprise AI controls.

Run from the repo root:
    .venv/Scripts/python cheat-sheets/labs/ai-controls-coverage/demo.py
All companies, apps and inventories are FAKE. Product names are examples, not endorsements.
"""

from __future__ import annotations

from aisec_lab import load_lab_module

cov = load_lab_module(__file__, "coverage")

for name in ("startup", "azure_enterprise", "multicloud"):
    print(cov.render(cov.fixture(name)))
    print()
