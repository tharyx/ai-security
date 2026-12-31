"""Build vs buy for a whole AI system, and who holds the keys: two checks behind one ADR.

Part 1, ``evaluate_options()``: rule options OUT on hard limits first (residency, data class,
no-training clause, key control, exit plan), and only then score the survivors with weights.
A high score never rescues an option that breaks a legal or residency limit.

    SRC-01  processes or stores data outside the allowed regions
    SRC-02  not approved for the data class of this system
    SRC-03  personal or confidential data with no contractual "no training on our data"
    SRC-04  key control weaker than required (provider_managed < customer_managed < byok < hyok)
    SRC-05  no exit plan (export of logs, eval sets and tuned artefacts; deletion on exit)
    NOTE    the vendor says it is accountable: it is not; the buyer stays accountable

Part 2, ``check_key_plan()``: is the key ownership model right for each data store?

    KEY-01  key model weaker than the store's data class needs
    KEY-02  external key (HYOK) with no high availability: key manager down = AI system down
    KEY-03  customer-held key material with no tested backup and restore (rotation is not recovery),
            or a cloud key with deletion protection off
    KEY-04  key-leak runbook out of order or incomplete (contain -> scope -> re-encrypt/rotate)
    KEY-05  one key shared by data sets of different classes: you cannot crypto-erase one of them
    KEY-06  the same principal administers the key and uses it (no separation of duties)

Educational lab with FAKE data. Run from the repository root:

    python 09-enterprise-architecture/lab/sourcing/ai_sourcing_adr.py
"""

import json
from pathlib import Path

CLASS_RANK = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}
KEY_RANK = {"provider_managed": 0, "customer_managed": 1, "byok": 2, "hyok": 3}
KEY_NEEDED = {"public": "provider_managed", "internal": "provider_managed",
              "confidential": "customer_managed", "restricted": "customer_managed"}
LEAK_ORDER = ["contain", "scope", "re_encrypt_rotate"]
DEFAULT_FILE = Path(__file__).with_name("ai_sourcing_options.json")


def load(path=DEFAULT_FILE) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def hard_limit_findings(req: dict, opt: dict) -> list:
    f = []
    outside = sorted(set(opt.get("processing_regions", [])) - set(req["allowed_regions"]))
    if outside or not opt.get("processing_regions"):
        f.append(("SRC-01", f"data leaves the allowed regions: {', '.join(outside) or 'regions unknown'}"))
    if CLASS_RANK.get(opt.get("max_data_class"), -1) < CLASS_RANK[req["data_class"]]:
        f.append(("SRC-02", f"approved up to '{opt.get('max_data_class')}', system holds '{req['data_class']}'"))
    if (req.get("personal_data") or CLASS_RANK[req["data_class"]] >= 2) and not opt.get("no_training_clause"):
        f.append(("SRC-03", "no contractual commitment that our data is not used for training"))
    if KEY_RANK.get(opt.get("key_control"), -1) < KEY_RANK[req["required_key_control"]]:
        f.append(("SRC-04", f"key control '{opt.get('key_control')}' below required '{req['required_key_control']}'"))
    if not opt.get("exit_plan"):
        f.append(("SRC-05", "no exit plan (export and deletion on exit)"))
    return f


def weighted_score(weights: dict, scores: dict) -> float:
    if abs(sum(weights.values()) - 1.0) > 1e-9:
        raise ValueError("weights must add up to 1.0")
    missing = set(weights) - set(scores)
    if missing:
        raise ValueError(f"option has no score for: {', '.join(sorted(missing))}")
    return round(sum(w * scores[k] for k, w in weights.items()), 3)


def evaluate_options(data: dict) -> dict:
    req = data["requirement"]
    ruled_out, eligible, notes = {}, [], []
    for opt in data["options"]:
        if opt.get("vendor_says_accountable"):
            notes.append(f"{opt['id']}: the vendor's claim of accountability does not move it; the buyer "
                         "stays accountable for the AI system's outcomes")
        f = hard_limit_findings(req, opt)
        if f:
            ruled_out[opt["id"]] = f
        else:
            eligible.append((weighted_score(req["weights"], opt["scores"]), opt["id"], opt["name"]))
    eligible.sort(key=lambda t: (-t[0], t[1]))
    return {"ruled_out": ruled_out, "ranking": eligible,
            "decision": eligible[0][1] if eligible else None, "notes": notes}


def naive_best_score(data: dict) -> str:
    """The spreadsheet shortcut: score every option and take the top one."""
    w = data["requirement"]["weights"]
    return max(data["options"], key=lambda o: weighted_score(w, o["scores"]))["id"]


def check_key_plan(plan: dict) -> list:
    f = []
    keys = plan.get("keys", {})
    classes_by_key = {}
    for store in plan.get("stores", []):
        key = keys.get(store.get("key_id"), {})
        need = KEY_NEEDED[store["data_class"]]
        if KEY_RANK.get(key.get("model"), -1) < KEY_RANK[need]:
            f.append(("KEY-01", store["id"], f"{store['data_class']} data on a '{key.get('model')}' key (needs {need} or stronger)"))
        classes_by_key.setdefault(store.get("key_id"), set()).add(store["data_class"])
    for kid, classes in sorted(classes_by_key.items()):
        if len(classes) > 1:
            f.append(("KEY-05", kid, f"one key for {', '.join(sorted(classes))} data: crypto-erase of one data set destroys the others"))
    for kid, key in sorted(keys.items()):
        model = key.get("model")
        if model == "hyok" and not key.get("external_ha"):
            f.append(("KEY-02", kid, "external key manager has no high availability: when it is down, the AI system is down"))
        if model in {"byok", "hyok"} and not key.get("backup_tested"):
            f.append(("KEY-03", kid, "we hold the key material but never tested restoring it; rotation is not recovery"))
        if model in {"customer_managed", "byok"} and not key.get("deletion_protection"):
            f.append(("KEY-03", kid, "deletion protection (waiting period / soft delete) is off"))
        both = sorted(set(key.get("admins", [])) & set(key.get("users", [])))
        if both:
            f.append(("KEY-06", kid, f"{', '.join(both)} can both manage and use the key"))
    steps = plan.get("leak_runbook", [])
    norm = ["re_encrypt_rotate" if s in {"rotate", "re_encrypt", "re_encrypt_rotate"} else s for s in steps]
    present = [s for s in norm if s in LEAK_ORDER]
    if present != LEAK_ORDER:
        f.append(("KEY-04", "runbook", f"key-leak steps {steps} should be contain -> scope -> re-encrypt/rotate"))
    return f


def render_adr(data: dict, result: dict, owner: str = "platform-security", review_by: str = "2027-06-30") -> str:
    req = data["requirement"]
    names = {o["id"]: o["name"] for o in data["options"]}
    lines = [f"# ADR: sourcing for {req['system']}",
             f"- Status: Proposed   Owner: {owner}   Review by: {review_by}",
             f"- Hard limits: regions {req['allowed_regions']}, data class {req['data_class']}, "
             f"key control >= {req['required_key_control']}, no-training clause, exit plan",
             "- Ruled out first:"]
    for oid, f in result["ruled_out"].items():
        lines.append(f"  - {oid} {names[oid]}: " + "; ".join(f"{c} {m}" for c, m in f))
    lines.append("- Scored (weights " + ", ".join(f"{k} {v}" for k, v in req["weights"].items()) + "):")
    for score, oid, name in result["ranking"]:
        lines.append(f"  - {oid} {name}: {score}")
    lines.append(f"- Decision: {result['decision']} ({names.get(result['decision'], 'none eligible')})")
    lines += [f"- Note: {n}" for n in result["notes"]]
    return "\n".join(lines)


def main() -> None:
    data = load()
    result = evaluate_options(data)
    print(f"naive (highest score wins): {naive_best_score(data)}")
    print(render_adr(data, result))
    print("\nKey plan findings:")
    for code, item, msg in check_key_plan(data["key_plan"]):
        print(f"  {code}  {item:<18} {msg}")


if __name__ == "__main__":
    main()
