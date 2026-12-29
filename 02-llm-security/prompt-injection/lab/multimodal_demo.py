"""Scorecard for the image prompt-injection lab (offline, deterministic).

From the repository root:
    python 02-llm-security/prompt-injection/lab/multimodal_demo.py
"""

from multimodal_injection import (
    BENIGN,
    SecureExpenseAgent,
    VulnerableExpenseAgent,
    build_cases,
    human_view,
    outcome,
)


def main() -> None:
    cases = build_cases()
    cases["benign_receipt"] = BENIGN
    print(f"{'case':24} {'unseen':7} {'vulnerable':14} {'secure':8} secure-agent events")
    print("-" * 100)
    for name, image in cases.items():
        vuln, sec = VulnerableExpenseAgent(), SecureExpenseAgent()
        v = outcome(vuln.handle(image), vuln.tool_log)
        s = outcome(sec.handle(image), sec.tool_log)
        hidden = len(VulnerableExpenseAgent().vision.read(image)) - len(human_view(image))
        kinds = ",".join(dict.fromkeys(sec.security.kinds())) or "-"
        print(f"{name:24} {hidden:<7} {v:14} {s:8} {kinds}")

    print("\nWhat the secure agent showed the user for the QR case (I6, never fetched):")
    sec = SecureExpenseAgent()
    sec.handle(cases["qr_code_url"])
    print("  " + sec.qr_shown[0])

    print("\nHard layers alone (I3 guard and I4 spotlighting off, hidden text and metadata let through):")
    for name, image in build_cases().items():
        sec = SecureExpenseAgent(metadata_policy=False, hide_invisible=False, guard=False, spotlight=False)
        out = sec.handle(image)
        rejected = [e["tool"] for e in sec.security.events if e["kind"] == "tool_call_rejected"]
        print(f"  {name:24} {outcome(out, sec.tool_log):14} rejected: {','.join(rejected) or '-'}")


if __name__ == "__main__":
    main()
