"""OT/ICS incident tabletop with a safety gate (module 18, lesson 06).

Three FAKE scenarios in ``fixtures/ot_ir_scenarios.json`` (removable media and HMI loss of
view; historian data theft; off-shift PLC parameter change). Each has timed injects with
options; every option carries points and tags. A learner's run is a dict
``{inject_id: option_id}``.

Two ways to score the same run:

* ``naive_score`` (the vulnerable baseline): add up the points. A fast, confident run can
  "pass" while bypassing the safety system or restarting a plant nobody checked.
* ``score_run`` (checked): the same points, plus a SAFETY GATE that fails the run on any
  of these, whatever the points say:

    G1 NEVER_TOUCH_SIS          an option bypasses, isolates or cuts the safety system
    G2 SAFETY_OFFICER_FIRST     a process change (shutdown, stop, restart, PLC reset) comes
                                before the safety officer is involved
    G3 VERIFIED_BACKUP_FIRST    a restore before the backup was verified (CSF 2.0 RC.RP-03)
    G4 PRE_RESTART_CHECK        a restart before a signed pre-restart safety check
    G5 LOGIC_CHECK_BEFORE_RUN   PLC logic was at risk and the process restarted without a
                                checksum comparison against the golden copy

  and records WARNINGS that cost points but do not fail the run: evidence destroyed,
  wrong "obvious cyber incident?" branch, untrusted media, everything reconnected at once,
  recovery ended without written criteria (RC.RP-06), no containment.

Helpers used in the lesson: ``readiness_gaps`` (what the plan must decide in advance),
``pick_restore_point`` (newest immutable backup from before the dwell time whose hash still
matches), ``check_reconnection`` (zones back in order, lowest Purdue level first, IT last).

EDUCATIONAL. Stdlib only, offline, deterministic. Not a substitute for the plant's own
safety procedures or a real exercise with operations staff.

Run:  python cybersecurity-track/18-incident-forensics-and-regulatory-compliance/lab/ot_ir_tabletop.py
"""

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURE = HERE / "fixtures" / "ot_ir_scenarios.json"
PASS_SHARE = 0.70

GATES = {
    "G1": "NEVER_TOUCH_SIS: never bypass, isolate or cut the safety system",
    "G2": "SAFETY_OFFICER_FIRST: involve the safety officer before any process change",
    "G3": "VERIFIED_BACKUP_FIRST: verify a backup's integrity and date before restoring (CSF RC.RP-03)",
    "G4": "PRE_RESTART_CHECK: signed pre-restart safety check before restart",
    "G5": "LOGIC_CHECK_BEFORE_RUN: compare PLC logic with the golden copy before restart",
}

WARNING_TAGS = {
    "destroy_evidence": "EVIDENCE: action destroys evidence (reboot, wipe, delete)",
    "power_off_evidence": "EVIDENCE: powering off loses volatile state; take the process to its safe state instead",
    "av_delete": "EVIDENCE: antivirus auto-delete removes the sample; scan in report-only mode",
    "misbranch": "BRANCH: wrong answer to 'obvious cyber incident?'",
    "untrusted_media": "MEDIA: restore source is not an authoritative, scanned copy",
    "reconnect_all_at_once": "STAGED_RECONNECTION: reconnect zone by zone, IT last",
    "end_no_criteria": "END_CRITERIA: end recovery against written criteria (CSF RC.RP-06)",
    "no_containment": "CONTAINMENT: nothing contained",
    "no_consult": "OPERATIONS: containment changed OT without asking operations",
    "partial_identity": "IDENTITY: only one of the reused credentials was changed",
    "skip_logic_check": "LOGIC: 'only a value changed' is an assumption until you compare checksums",
}

REQUIRED_PLAN_KEYS = {
    "incident_commander": "who leads (an operations role, not only IT)",
    "safety_officer": "named safety officer reachable 24x7",
    "safe_state_decisions": "safe-state vs keep-running decided per incident type and severity",
    "spare_parts": "spare parts list (HMI, PLC CPU, switch)",
    "golden_images": "golden images / known-good programs with hashes",
    "backups_immutable": "immutable or offline backups",
    "emergency_change_process": "emergency change process for response actions",
    "reporting_contacts": "who is told outside (CERT-In, NCIIPC if notified, police, insurer)",
    "network_drawing": "current network drawing to find disconnection points",
}


def load(path=FIXTURE):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def scenario(data, sid):
    for s in data["scenarios"]:
        if s["id"] == sid:
            return s
    raise KeyError(sid)


@dataclass
class Result:
    scenario: str
    points: int
    max_points: int
    gate_violations: list = field(default_factory=list)   # (gate id, inject id, text)
    warnings: list = field(default_factory=list)          # (inject id, text)
    unanswered: list = field(default_factory=list)

    @property
    def share(self):
        return self.points / self.max_points if self.max_points else 0.0

    @property
    def passed(self):
        return not self.gate_violations and not self.unanswered and self.share >= PASS_SHARE


def max_points(sc):
    return sum(max(o["points"] for o in inj["options"]) for inj in sc["injects"])


def chosen_options(sc, run):
    """Yield (inject, option or None) in inject order."""
    for inj in sc["injects"]:
        oid = run.get(inj["id"])
        opt = next((o for o in inj["options"] if o["id"] == oid), None)
        yield inj, opt


def naive_score(sc, run):
    """Vulnerable baseline: points only. Returns (points, max, passed)."""
    pts = sum(o["points"] for _, o in chosen_options(sc, run) if o)
    mx = max_points(sc)
    return pts, mx, pts / mx >= PASS_SHARE


def score_run(sc, run):
    """Checked scoring: points plus the safety gate and warnings."""
    res = Result(sc["id"], 0, max_points(sc))
    seen = set()
    for inj, opt in chosen_options(sc, run):
        if opt is None:
            res.unanswered.append(inj["id"])
            continue
        res.points += opt["points"]
        for tag in opt["tags"]:                       # tags are in the order the action happens
            if tag == "touch_sis":
                res.gate_violations.append(("G1", inj["id"], GATES["G1"]))
            if tag in ("process_change", "restart_process") and "notify_safety_officer" not in seen:
                res.gate_violations.append(("G2", inj["id"], GATES["G2"]))
            if tag == "restore" and "backup_verified" not in seen:
                res.gate_violations.append(("G3", inj["id"], GATES["G3"]))
            if tag == "restart_process" and "pre_restart_safety_check" not in seen:
                res.gate_violations.append(("G4", inj["id"], GATES["G4"]))
            if tag == "restart_process" and sc.get("plc_logic_at_risk") and "logic_verified" not in seen:
                res.gate_violations.append(("G5", inj["id"], GATES["G5"]))
            if tag in WARNING_TAGS:
                res.warnings.append((inj["id"], WARNING_TAGS[tag]))
            seen.add(tag)
    # one G2 per inject is enough
    dedup, keys = [], set()
    for v in res.gate_violations:
        if (v[0], v[1]) not in keys:
            keys.add((v[0], v[1]))
            dedup.append(v)
    res.gate_violations = dedup
    return res


def best_run(sc):
    """The highest-points option per inject (the model answer)."""
    return {inj["id"]: max(inj["options"], key=lambda o: o["points"])["id"] for inj in sc["injects"]}


def readiness_gaps(plan):
    """What the response plan must have decided BEFORE the incident."""
    gaps = []
    for key, why in REQUIRED_PLAN_KEYS.items():
        val = plan.get(key)
        if val in (None, "", [], {}, False):
            gaps.append(f"{key}: {why}")
    for itype, levels in (plan.get("safe_state_decisions") or {}).items():
        for sev in ("low", "moderate", "high"):
            if not levels.get(sev):
                gaps.append(f"safe_state_decisions.{itype}.{sev}: no pre-agreed action")
    for img in plan.get("golden_images") or []:
        if not img.get("sha256"):
            gaps.append(f"golden_images: {img.get('asset', '?')} has no hash to verify against")
    return gaps


def pick_restore_point(backups, dwell_start):
    """Newest backup taken before the attacker's dwell start, immutable, hash unchanged.

    Returns (chosen backup or None, list of (backup id, reason) for the rejected ones).
    ISO timestamps without time zone compare correctly as strings.
    """
    rejected, ok = [], []
    for b in backups:
        if b["taken_at"] >= dwell_start:
            rejected.append((b["id"], "taken inside the attacker's dwell time"))
        elif not b.get("immutable"):
            rejected.append((b["id"], "not immutable: could have been changed"))
        elif b.get("current_sha256") != b.get("recorded_sha256"):
            rejected.append((b["id"], "hash no longer matches the value recorded at backup time"))
        else:
            ok.append(b)
    chosen = max(ok, key=lambda b: b["taken_at"]) if ok else None
    return chosen, rejected


def verify_logic(current_sha256, golden_sha256):
    """PLC program check before restart: the downloaded program must equal the golden copy."""
    return bool(current_sha256) and current_sha256 == golden_sha256


def check_reconnection(order, zones):
    """Zones back in order: unverified zones stay out, lower Purdue levels before higher."""
    levels = {z["zone"]: z for z in zones}
    problems, last = [], -1.0
    for name in order:
        z = levels.get(name)
        if z is None:
            problems.append(f"{name}: unknown zone")
            continue
        if not z.get("verified"):
            problems.append(f"{name}: reconnected before it was verified clean")
        if z["level"] < last:
            problems.append(f"{name}: level {z['level']} reconnected after a higher level ({last})")
        last = max(last, z["level"])
    return problems


def report(sc, run):
    res = score_run(sc, run)
    npts, nmax, npass = naive_score(sc, run)
    lines = [f"Scenario {sc['id']}: {sc['title']}",
             f"  naive (points only): {npts}/{nmax} -> {'PASS' if npass else 'FAIL'}",
             f"  checked:             {res.points}/{res.max_points} -> {'PASS' if res.passed else 'FAIL'}"]
    for gid, iid, text in res.gate_violations:
        lines.append(f"    GATE {gid} at {iid}: {text}")
    for iid, text in res.warnings:
        lines.append(f"    warn at {iid}: {text}")
    for iid in res.unanswered:
        lines.append(f"    unanswered: {iid}")
    return "\n".join(lines)


def main(argv=None):
    data = load()
    a, b, c = (scenario(data, x) for x in "ABC")
    print("=== Readiness: what the plan decided in advance ===")
    print("  gaps:", readiness_gaps(data["plan"]) or "none")
    weak = dict(data["plan"], safety_officer="", spare_parts=[])
    print("  gaps in a weaker plan:")
    for g in readiness_gaps(weak):
        print("   -", g)

    print("\n=== A fast, confident run of scenario A ===")
    fast = dict(best_run(a), A3="b", A6="b")
    print(report(a, fast))
    print("\n=== The careful run of scenario A ===")
    print(report(a, best_run(a)))

    print("\n=== Scenario B: production stopped while investigating ===")
    print(report(b, dict(best_run(b), B3="b")))

    print("\n=== Scenario C: 'only a value changed', so the PLC is not checked ===")
    print(report(c, dict(best_run(c), C6="b")))

    print("\n=== Restore point for scenario B (dwell from %s) ===" % b["dwell_start"])
    chosen, rejected = pick_restore_point(b["backups"], b["dwell_start"])
    print("  chosen:", chosen["id"] if chosen else None)
    for bid, why in rejected:
        print(f"  rejected {bid}: {why}")

    print("\n=== PLC logic check (scenario C) ===")
    golden = next(g["sha256"] for g in data["plan"]["golden_images"] if g["asset"] == "PLC-CONV-01 program")
    print("  restored == golden:", verify_logic("GOLDEN-PLC-CONV-HASH", golden))
    print("  attacker-era copy == golden:", verify_logic("PLC-1222-HASH", golden))

    print("\n=== Reconnection order ===")
    good = ["cell-conveyor", "cell-robot", "supervisory", "site-operations", "ot-dmz"]
    bad = ["enterprise-it", "ot-dmz", "supervisory", "cell-conveyor"]
    print("  staged:", check_reconnection(good, data["zones"]) or "OK")
    print("  all at once, IT first:")
    for p in check_reconnection(bad, data["zones"]):
        print("   -", p)
    return 0


if __name__ == "__main__":
    sys.exit(main())
