"""Lint four citizen-built flows (two vulnerable, two hardened) and two declarative agents.

From the repository root:
    python 05-agent-security/low-code-agent-builders/lab/demo.py
"""

from pathlib import Path

import flow_linter as fl

FIX = Path(__file__).resolve().parent / "fixtures"
ALLOWED_HOSTS = ("corp.example",)
APPROVED_PACKAGES = ("n8n-nodes-community-pdf",)


def main() -> None:
    for name in ("vulnerable_invoice_agent", "hardened_invoice_agent",
                 "vulnerable_sales_digest", "hardened_sales_digest"):
        findings = fl.lint(fl.load(FIX / f"{name}.json"), ALLOWED_HOSTS, APPROVED_PACKAGES)
        verdict = "PUBLISH" if fl.gate(findings) else "BLOCK"
        print(f"{name:26} {verdict:8} {len(findings)} findings")
        for f in findings:
            print(f"  {f.rule} {f.severity:8} {f.cd_sec}  {f.node:12} {f.message}")
        print()
    for name in ("vulnerable_questionnaire_agent", "hardened_questionnaire_agent"):
        findings = fl.lint_declarative_agent(fl.load(FIX / f"{name}.json"))
        verdict = "SHARE" if fl.gate(findings) else "BLOCK"
        print(f"{name:30} {verdict:6} {len(findings)} findings")
        for f in findings:
            print(f"  {f.rule} {f.severity:8} {f.cd_sec}  {f.node:22} {f.message}")
        print()


if __name__ == "__main__":
    main()
