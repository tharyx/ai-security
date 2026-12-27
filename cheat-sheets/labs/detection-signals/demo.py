"""Demo: run one detection rule per attack (37) over 18 fake log sources, then score coverage.

Run from the repo root:
    .venv/Scripts/python cheat-sheets/labs/detection-signals/demo.py
"""

from __future__ import annotations

from collections import Counter

from aisec_lab import load_lab_module

D = load_lab_module(__file__, "detectors")
FX = D.FX

SHORT = {"idp": "IdP", "edr": "EDR", "dns": "DNS", "netflow": "NDR/flow", "waf": "WAF", "api": "API gw",
         "cloud": "Cloud audit", "edge": "Edge appl.", "ci": "CI", "agent": "Agent logs", "helpdesk": "Help desk",
         "dlp": "DLP", "email": "Email", "db": "DB audit", "payments": "Payments", "calls": "Calls",
         "mlops": "MLOps", "inference": "Inference"}


def src_names(keys) -> str:
    return " + ".join(SHORT[k] for k in keys)


def main() -> None:
    ds, truth = D.load_datasets(), D.load_truth()
    planted = Counter(i.split("-")[0] for t in truth.values() for i in t["event_ids"])

    print("== 1. Eighteen fake log sources (one day, 2026-11-03 UTC; some with history days) ==")
    print(f"  {'source':<13}{'file':<22}{'events':>7}{'planted':>9}  real-world example")
    for k, (fname, desc) in FX.SOURCES.items():
        print(f"  {SHORT[k]:<13}{fname:<22}{len(ds[k]):>7}{planted[k]:>9}  {desc.split('(')[1].rstrip(')')}")
    print(f"  total: {sum(len(v) for v in ds.values())} events, {len(truth)} planted attack scenarios")

    full = D.run_all(ds)
    rows = D.scorecard(full, truth)
    print("\n== 2. Scorecard: one rule per attack, all sources onboarded ==")
    print(f"  {'group':<18}{'attack':<27}{'needs':<20}{'found':<6}{'alerts':>6}{'TP':>4}{'X':>3}{'FP':>4}"
          f"{'prec':>6}  {'severity':<9}ATT&CK (verify)")
    for r in rows:
        prec = "-" if r["precision"] is None else f"{r['precision']:.0%}"
        print(f"  {r['group']:<18}{r['attack']:<27}{src_names(r['sources']):<20}{'yes' if r['detected'] else 'NO':<6}"
              f"{r['alerts']:>6}{r['tp']:>4}{r['cross']:>3}{r['fp']:>4}{prec:>6}  {r['severity']:<9}{', '.join(r['attck'])}")
    found = sum(r["detected"] for r in rows)
    fp = sum(r["fp"] for r in rows)
    print(f"  detected {found}/{len(rows)} planted attacks | {len(full.alerts)} alerts | "
          f"{sum(r['tp'] for r in rows)} TP, {sum(r['cross'] for r in rows)} cross-scenario (X), {fp} false positive(s)")

    print("\n== 3. One line of evidence per attack (what the analyst sees first) ==")
    seen = set()
    for a in full.alerts:
        if D.classify(a, truth) == "TP" and a.rule not in seen:
            seen.add(a.rule)
            print(f"  [{a.severity:<8}] {a.attack:<26} {a.summary[:125]}")

    print("\n== 4. Noise: false positives, cross-scenario hits, allow-listed look-alikes ==")
    for a in full.alerts:
        kind = D.classify(a, truth)
        if kind != "TP":
            label = "FALSE POSITIVE" if kind == "FP" else "CROSS-SCENARIO"
            print(f"  {label:<15} {a.rule:<18} {a.summary[:100]}")
    for rule_key, ents in D.suppressed(ds).items():
        for e in ents:
            print(f"  ALLOW-LISTED    {rule_key:<18} {e} would alert without the allow-list")
    print("  tricky benign that did NOT alert: office-NAT password-expiry burst (6 users), one slow MFA approve,")
    print("    Wi-Fi->mobile IP change (same ASN), traveller with fresh MFA, verified-app consent, certutil -hashfile,")
    print("    w3wp->csc.exe, backup agent writing 150 files, chat keep-alive (CV ~0.4), flash sale (no 5xx),")
    print("    O'Brien / 'select a plan' / 'union station' searches, partner API IP change at normal rate,")
    print("    month-end report surge from a known IP, 1.5 GB video to SharePoint, verified MFA reset,")
    print("    org-only bucket policy, 0.0.0.0/0 on 443, routine VPN config change, nightly expdp job, daytime 150k-row query,")
    print("    room device's daily device-code sign-in, traveller's inbox rule on his known laptop, office MFA registration,")
    print("    QR parking pass + phone sign-in from home, SCCM encoded PowerShell, screen-reader hooks, browser reading its")
    print("    own cookies, 200-file temp cleanup, disk imager raw READ, marketing burst (handshakes complete), AI-written")
    print("    newsletter (AI score 0.97), real vendor's bank change, verified CEO payment, coding agent's git/pytest,")
    print("    reviewed training data, daily model deploy download, load test (identical, confident)")

    print("\n== 5. Which log source would have caught it ==")
    print(f"  {'attack':<27}{'this lab needs':<22}{'optional':<12}also visible in (real life)")
    for r in D.RULES:
        print(f"  {r.attack:<27}{src_names(r.required):<22}{src_names(r.optional) or '-':<12}{r.also}")

    print("\n== 6. Onboarding priority: drop ONE source, count the detections you lose ==")
    loss = []
    for k in FX.SOURCES:
        res = D.run_all(ds, set(FX.SOURCES) - {k})
        sc = {r["key"]: r for r in D.scorecard(res, truth)}
        lost = [r.attack for r in D.RULES if not sc[r.key]["detected"]]
        weaker = [r.attack for r in D.RULES if sc[r.key]["detected"]
                  and D.SEVERITY_ORDER.get(sc[r.key]["severity"], 0) < D.SEVERITY_ORDER.get(
                      next(x for x in rows if x["key"] == r.key)["severity"], 0)]
        loss.append((len(lost), k, lost, weaker))
    for n, k, lost, weaker in sorted(loss, key=lambda x: (-x[0], x[1])):
        parts = ([", ".join(lost)] if lost else []) + ([f"weaker: {', '.join(weaker)}"] if weaker else [])
        print(f"  without {SHORT[k]:<13} lose {n:>2}: {'; '.join(parts)}")

    print("\n== 7. 'If you only had IdP + EDR logs' ==")
    small = D.run_all(ds, {"idp", "edr"})
    srows = D.scorecard(small, truth)
    kept = [r for r in srows if r["detected"]]
    print(f"  detected {len(kept)}/{len(srows)} (all sources: {found}/{len(rows)})")
    for r in srows:
        if r["detected"]:
            note = " (degraded: severity " + r["severity"] + ", no call record)" if r["key"] == "vishing_mfa_reset" else ""
            print(f"    kept    {r['attack']}{note}")
    for r in D.RULES:
        if r.key in small.skipped:
            missing = [s for s in r.required if s not in ("idp", "edr")]
            print(f"    MISSED  {r.attack:<27} needs {src_names(missing)}")
    print("  Note: a real EDR also records DNS queries and network connections (Sysmon 22/3, DeviceNetworkEvents),")
    print("  so in real life IdP + EDR partly covers DNS tunnelling, beaconing, scanning and floods. This lab keeps those")
    print("  in their own sources. The AI-era rules mostly need NEW sources (MLOps, inference, payments): plan for them.")


if __name__ == "__main__":
    main()
