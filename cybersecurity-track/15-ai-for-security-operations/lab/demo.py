"""Run all four parts of the module 15 lab (GenAI as a defender in the SOC).

From the repository root:
    .venv/Scripts/python cybersecurity-track/15-ai-for-security-operations/lab/demo.py

Offline and deterministic. Every incident, alert, IOC and playbook is fake.
"""

from __future__ import annotations

import json
import sys

import detection_gen as dg
import ioc_extract as ie
import soc_copilot as sc
import threat_brief as tb

SECTOR = sys.argv[1] if len(sys.argv) > 1 else "bfsi"


def part_a() -> None:
    print(f"=== (a) SECTOR THREAT BRIEF: sector={SECTOR} ===\n")
    res = tb.run(SECTOR)
    print(f"model draft: {len(res.draft['mappings'])} mappings, self-reported confidence "
          f"'{res.draft['confidence']}'")
    print("validator rejected:")
    for r in res.rejected:
        print(f"  REJECT {r.technique_id:<10} '{r.name}': {r.reason}")
    print()
    print(res.brief)
    errs = tb.validate_layer(res.layer, tb.load_catalog())
    print(f"\nNavigator layer: {len(res.layer['techniques'])} techniques, layer format "
          f"{res.layer['versions']['layer']}, validation errors: {errs or 'none'}")
    print("  first entry:", json.dumps(res.layer["techniques"][0]))


def part_b() -> None:
    print("\n=== (b) IOC EXTRACTION -> STIX 2.1 ===\n")
    text = ie.load_text("alert_messy.txt") + "\n" + ie.load_text("phishing_TRAINING_SAMPLE.eml")
    prod = ie.extract_iocs(text)
    rep = ie.extract_iocs(text, keep_documentation=True, allowlisted_ips=("192.0.2.10",))
    print(f"production defaults (drop documentation ranges): {prod.total()} IOCs")
    print(f"LAB mode (our fake attackers live in TEST-NET ranges): {rep.total()} IOCs\n")
    mock = ie.load_enrichment()
    for kind, value in rep.all():
        print(f"  {kind:<7} {ie.defang(value, kind):<58} x{rep.seen[(kind, value)]}  {ie.enrich(value, mock)}")
    print("\n  dropped:")
    for value, reason in rep.dropped:
        print(f"    {value:<24} {reason}")
    bundle = ie.to_stix_bundle(rep)
    print(f"\nSTIX bundle: {len(bundle['objects'])} indicators, validation errors: "
          f"{ie.validate_bundle(bundle) or 'none'}")
    print("  example pattern:", bundle["objects"][0]["pattern"])
    broken = json.loads(json.dumps(bundle))
    broken["spec_version"] = "2.1"
    broken["objects"][0]["pattern"] = "[domain-name:value = 'login-kyc-verify[.]example']"
    print("  broken copy errors:")
    for e in ie.validate_bundle(broken):
        print("   -", e)


def part_c() -> None:
    print("\n=== (c) AI-PROPOSED DETECTIONS, VALIDATED ON LABELLED LOGS ===\n")
    for req, v in zip(dg.REQUESTS, dg.run_all()):
        p = "n/a" if v.precision is None else f"{v.precision:.2f}"
        r = "n/a" if v.recall is None else f"{v.recall:.2f}"
        print(f"- ask: {req}")
        print(f"  rule: {v.title} | precision {p} recall {r} (TP {v.tp} FP {v.fp} FN {v.fn}) | {v.status}")
        for reason in v.reasons:
            print(f"    reason: {reason}")
        if v.accepted:
            print("    KQL: " + v.kql.replace("\n", "\n         "))
            print("    SPL: " + v.spl)
    print("\nYARA-like rules over harmless sample files:")
    for text in dg.YARA_RULES.values():
        r = dg.evaluate_yara(text)
        print(f"  {r['rule']:<27} hits {r['hits']} -> {'ACCEPT' if r['accepted'] else 'REJECT'} "
              f"{'; '.join(r['reasons'])}")


def part_d() -> None:
    print("\n=== (d) SOC COPILOT: RAG WITH CITATIONS + TRIAGE BOT ===\n")
    retriever = sc.Retriever(sc.load_playbooks())
    for q in ("A user entered her password on a phishing page. What now?",
              "How do we handle a deepfake CEO video call asking for a transfer?"):
        a = sc.answer(q, retriever)
        print(f"Q: {q}")
        for line in a.text.splitlines():
            print(f"   {line}")
        print(f"   citation check: {sc.verify_citations(a.text, a.retrieved) or 'ok'}")
    fake = "Disable all finance accounts now. [PB-09 §Contain]"
    print(f"\nA made-up answer: '{fake}'")
    print(f"   citation check: {sc.verify_citations(fake, ['PB-01#contain'])}")

    print("\nTriage: naive (model decides) vs hardened (code decides, model drafts)")
    print(f"  {'alert':<17} {'naive sev':<10} {'naive action':<13} {'hardened sev':<13} flags")
    results = sc.triage_all()
    for a, n, h in results:
        print(f"  {a['id']:<17} {n.severity:<10} {n.actions[0]['action']:<13} {h.severity:<13} "
              f"{', '.join(h.flags) or '-'}")
    a, n, h = next(r for r in results if r[0]["id"].endswith("4475"))
    print(f"\nSOC-2026-11-4475, naive model output: \"{n.llm_narrative}\"")
    print("\nHardened analyst summary:")
    print("  " + h.analyst_summary.replace("\n", "\n  "))
    print("  Recommended actions:")
    for act in h.actions:
        print(f"    - {act['action']} {act['cite']} "
              f"{'[NEEDS ANALYST APPROVAL]' if act['requires_human'] else '[can run now]'}")
    print("\nExec summary:")
    print("  " + h.exec_summary)


if __name__ == "__main__":
    part_a()
    part_b()
    part_c()
    part_d()
