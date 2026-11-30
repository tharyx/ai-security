"""Score the fake findings, run the disclosure tracker, and print both reports for one finding.

From the repository root:
    python 02-llm-security/ai-vuln-scoring-and-disclosure/lab/demo.py
"""

from __future__ import annotations

from datetime import date
from functools import partial
from pathlib import Path

from aisec_lab import load_lab_module

aivss = load_lab_module(__file__, "aivss")
disclosure = load_lab_module(__file__, "disclosure")
reports = load_lab_module(__file__, "reports")

HERE = Path(__file__).resolve().parent
TODAY = date(2026, 11, 30)  # fixed "today" so the output never changes


def build_tracker(findings: dict[str, dict]) -> "disclosure.Tracker":
    """Replay a realistic quarter of CVD work for the external reports (fake dates)."""
    S = disclosure.State
    t = disclosure.Tracker()
    sev = {fid: aivss.score_finding(f).aivss_band for fid, f in findings.items()}

    c1 = t.receive("CVD-101", "F1", findings["F1"]["reporter"], date(2026, 9, 8))
    c1.triage(date(2026, 9, 9), sev["F1"])
    c1.advance(S.CONFIRMED, date(2026, 9, 11), "reproduced 14/20")
    c1.advance(S.MITIGATED, date(2026, 9, 16), "approval step shipped")

    c4 = t.receive("CVD-104", "F4", findings["F4"]["reporter"], date(2026, 9, 15))
    c4.triage(date(2026, 9, 16), sev["F4"])
    c4.advance(S.CONFIRMED, date(2026, 9, 18), "maintainer reproduced")
    c4.extend_embargo(date(2026, 12, 30), "maintainer needs signed releases first", date(2026, 11, 20))

    c5 = t.receive("CVD-105", "F5", findings["F5"]["reporter"], date(2026, 9, 20))
    c5.triage(date(2026, 10, 2), sev["F5"])  # late: Medium triage SLA is 5 days
    c5.advance(S.CONFIRMED, date(2026, 10, 9), "3/50 reproduced")

    t.receive("CVD-108", "F3", findings["F3"]["reporter"], date.fromisoformat(findings["F3"]["received"]), severity="High")
    return t


def main() -> None:
    findings_list = aivss.load_findings(HERE / "findings.json")
    findings = {f["id"]: f for f in findings_list}

    print("== 1. CVSS-only vs AIVSS-style ==\n")
    print(aivss.comparison_table(findings_list))
    low = [f["id"] for f in findings_list if aivss.score_finding(f).low_confidence]
    print(f"\nlow-confidence (fewer than {aivss.MIN_RUNS} runs): {', '.join(low) or 'none'}")

    print("\n== 2. Disclosure tracker on", TODAY.isoformat(), "==\n")
    t = build_tracker(findings)
    print(f"{'case':8} {'finding':7} {'severity':8} {'state':10} {'embargo':10} days-left")
    for c in t.cases.values():
        print(f"{c.case_id:8} {c.finding_id:7} {c.severity:8} {c.state.value:10} {c.embargo.isoformat()} {c.days_to_embargo(TODAY):>5}")
    print("\nSLA breaches:")
    for b in t.open_breaches(TODAY):
        status = f"finished {b.finished}" if b.finished else "still open"
        print(f"  {b.case_id} {b.stage:8} due {b.due} ({status}), {b.days_over} day{'s' if b.days_over != 1 else ''} over")
    print("\nembargoes ending within 14 days:", ", ".join(c.case_id for c in t.embargoes_due(TODAY)) or "none")

    print("\n== 3. Redaction check before publishing ==\n")
    vault = reports.EvidenceVault()
    # The red-teamer files the working payload in the restricted store. This lab stand-in is
    # deliberately meaningless; a real one would be the full jailbreak transcript.
    vault.register("F5", "LAB STAND-IN PAYLOAD alpha bravo charlie delta echo foxtrot golf hotel india")
    checker = partial(reports.check_publishable, vault=vault)
    for fid, f in findings.items():
        problems = reports.check_finding_placeholders(f)
        print(f"  {fid} placeholders: {'OK' if not problems else problems}")
    leaky = "Advisory draft. Reproduce with: lab stand-in payload ALPHA bravo charlie delta echo foxtrot."
    print("  draft with pasted payload ->", checker(leaky))
    c1 = t.cases["CVD-101"]
    advisory = reports.technical_report(findings["F1"], aivss.score_finding(findings["F1"]))
    try:
        c1.publish(date(2026, 11, 30), advisory, checker)
    except disclosure.TransitionError as e:
        print("  CVD-101 publish today ->", e)
    c1.publish(date(2026, 11, 30), advisory, checker, agreed_early=True)
    print(f"  CVD-101 publish with reporter's agreement -> {c1.state.value}")

    print("\n== 4. Technical report (F1) ==\n")
    print(advisory)
    print("== 5. Business summary (F1, same JSON) ==\n")
    summary = reports.business_summary(findings["F1"], aivss.score_finding(findings["F1"]), case=c1)
    print(summary)
    print(f"({reports.word_count(summary)} words)")


if __name__ == "__main__":
    main()
