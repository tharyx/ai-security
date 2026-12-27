"""User access review (UAR): HR truth vs three systems, with SoD, certification sheets and an evidence pack.

The lab joins an HR roster with account exports from a directory (Entra ID-like), an Oracle
database (the DBA angle) and a payments SaaS, then checks every account against a role model.

Finding codes
    UAR-01  leaver with an active account (critical if used after the leaving date or privileged)
    UAR-02  orphan account: no HR match and not a registered service account
    UAR-03  excess access / privilege creep: entitlement outside the role model, no valid exception
    UAR-04  segregation of duties (SoD) conflict, checked per PERSON across all systems
    UAR-05  dormant privileged account (no use for more than N days)
    UAR-06  account not reviewed within the required frequency (or never)
    UAR-07  review quality: self-certification or rubber-stamping

Each account gets its most serious life-cycle finding first: leavers and orphans are not also
reported as dormant or unreviewed, because the action (revoke) is already clear.

All people, accounts and systems in fixtures/uar/ are FAKE.

    python cybersecurity-track/19-grc-and-audit/lab/uar.py [--out <folder>]
"""

from __future__ import annotations

import csv
import hashlib
import json
import shutil
import sys
from dataclasses import asdict, dataclass, field
from datetime import date
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "uar"
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Account:
    system: str
    account: str
    active: bool
    entitlements: list[str]
    last_used: date | None
    created: date | None
    employee_id: str | None = None      # resolved owner (person)
    service_owner: str | None = None    # registered service account owner
    excluded: bool = False              # documented built-in exclusion


@dataclass
class Finding:
    code: str
    severity: str
    system: str
    account: str
    person: str
    message: str


@dataclass
class Result:
    as_of: date
    accounts: list[Account]
    findings: list[Finding]
    noted: list[str] = field(default_factory=list)     # items covered by a valid exception
    sod: dict[str, set[tuple[str, str]]] = field(default_factory=dict)  # person -> conflicting entitlements


def _d(s: str | None) -> date | None:
    return date.fromisoformat(s) if s else None


def _rows(name: str, folder: Path) -> list[dict]:
    with (folder / name).open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def load(folder: Path = FIXTURES) -> dict:
    return {
        "hr": {r["employee_id"]: r for r in _rows("hr_roster.csv", folder)},
        "dir": _rows("directory_accounts.csv", folder),
        "ora": _rows("oracle_paydb_users.csv", folder),
        "saas": _rows("payhub_saas_users.csv", folder),
        "catalog": json.loads((folder / "role_catalog.json").read_text(encoding="utf-8")),
        "certs": json.loads((folder / "certifications.json").read_text(encoding="utf-8")),
        "extracts": {k: v for k, v in json.loads((folder / "extracts.json").read_text(encoding="utf-8")).items()
                     if not k.startswith("_")},
        "folder": folder,
    }


def ora_name(person: dict) -> str:
    """Kestrel's naming convention: first initial + surname, upper case (RKUMAR)."""
    return (person["first_name"][0] + person["last_name"]).upper()


def normalise(data: dict) -> list[Account]:
    """Turn three differently shaped exports into one list of accounts, each mapped to an owner."""
    hr, cat = data["hr"], data["catalog"]
    by_email = {p["email"].lower(): eid for eid, p in hr.items()}
    by_ora = {ora_name(p): eid for eid, p in hr.items()}
    services = {(s["system"], s["account"]): s["owner"] for s in cat["service_accounts"]}
    builtin = set(cat["systems"]["ORA"].get("excluded_builtin", []))
    out: list[Account] = []

    for r in data["dir"]:
        out.append(Account("DIR", r["account"], r["enabled"] == "true", r["groups"].split(";"),
                           _d(r["last_sign_in"]), _d(r["created"]), r["employee_id"] or None))
    for r in data["ora"]:
        out.append(Account("ORA", r["username"], r["account_status"] == "OPEN", r["granted_roles"].split(";"),
                           _d(r["last_login"]), _d(r["created"]), by_ora.get(r["username"]),
                           excluded=r["username"] in builtin))
    for r in data["saas"]:
        out.append(Account("SAAS", r["email"], r["status"] == "active", r["roles"].split(";"),
                           _d(r["last_active"]), _d(r["created"]), by_email.get(r["email"].lower())))
    for a in out:
        a.service_owner = services.get((a.system, a.account))
    return out


def is_privileged(a: Account, cat: dict) -> bool:
    return any(e in cat["systems"][a.system]["privileged"] for e in a.entitlements)


def _last_certified(certs: dict) -> dict[tuple[str, str], tuple[date, str]]:
    done = {c["id"]: _d(c["completed"]) for c in certs["campaigns"]}
    last: dict[tuple[str, str], tuple[date, str]] = {}
    for dec in certs["decisions"]:
        key, when = (dec["system"], dec["account"]), done[dec["campaign"]]
        if key not in last or when > last[key][0]:
            last[key] = (when, dec["reviewer"])
    return last


def review(data: dict) -> Result:
    hr, cat, certs = data["hr"], data["catalog"], data["certs"]
    as_of = _d(cat["as_of"])
    accounts = normalise(data)
    out: list[Finding] = []
    noted: list[str] = []
    exceptions = {(x["employee_id"], x["system"], x["entitlement"]): x for x in cat["exceptions"]}
    last_cert = _last_certified(certs)
    flagged_lifecycle: set[tuple[str, str]] = set()
    held: dict[str, set[tuple[str, str]]] = {}        # person -> {(system, entitlement)} across systems

    for a in accounts:
        if a.excluded:
            continue
        key = (a.system, a.account)
        priv = is_privileged(a, cat)
        person = hr.get(a.employee_id) if a.employee_id else None

        # UAR-02 orphan
        if person is None and a.service_owner is None:
            if a.active:
                out.append(Finding("UAR-02", "critical" if priv else "high", a.system, a.account, "-",
                                   f"no HR match, not a registered service account; holds "
                                   f"{', '.join(a.entitlements)}; last used {a.last_used or 'never'}"))
                flagged_lifecycle.add(key)
            continue

        # UAR-01 leaver
        if person and person["status"] == "left":
            if a.active:
                end = _d(person["end_date"])
                used_after = a.last_used is not None and a.last_used > end
                sev = "critical" if used_after or priv else "high"
                note = f", USED after leaving on {a.last_used}" if used_after else ""
                out.append(Finding("UAR-01", sev, a.system, a.account, person["employee_id"],
                                   f"left {person['end_date']} but account is still active{note}"))
                flagged_lifecycle.add(key)
            continue

        if not a.active:
            continue

        # UAR-03 excess / privilege creep (people only; service accounts are owned, not role-based)
        if person:
            allowed = set(cat["roles"].get(person["job_title"], {}).get(a.system, []))
            allowed |= set(cat["systems"][a.system]["birthright"])
            prev = set(cat["roles"].get(person["previous_title"], {}).get(a.system, [])) if person["previous_title"] else set()
            excess = []
            for e in a.entitlements:
                held.setdefault(person["employee_id"], set()).add((a.system, e))
                if e in allowed:
                    continue
                ex = exceptions.get((person["employee_id"], a.system, e))
                if ex and _d(ex["expires"]) >= as_of:
                    noted.append(f"{a.system} {a.account}: '{e}' outside role, covered by {ex['id']} "
                                 f"until {ex['expires']} ({ex['reason']})")
                    continue
                excess.append((e, ex))
            if excess:
                sev = "high" if any(e in cat["systems"][a.system]["privileged"] for e, _ in excess) else "medium"
                msg = f"outside role '{person['job_title']}': " + ", ".join(e for e, _ in excess)
                if any(e in prev for e, _ in excess):
                    msg += f"; kept from previous role {person['previous_title']} (moved {person['title_since']})"
                for _, ex in excess:
                    if ex:
                        msg += f"; exception {ex['id']} expired {ex['expires']}"
                out.append(Finding("UAR-03", sev, a.system, a.account, person["employee_id"], msg))

        # UAR-05 dormant privileged
        if priv and key not in flagged_lifecycle:
            idle = (as_of - (a.last_used or a.created)).days
            if idle > cat["dormant_privileged_days"]:
                out.append(Finding("UAR-05", "high", a.system, a.account, a.employee_id or a.service_owner,
                                   f"privileged, unused for {idle} days (last used {a.last_used or 'never'})"))

        # UAR-06 not reviewed
        freq = cat["review_frequency_days"]["privileged" if priv else "standard"]
        cert = last_cert.get(key)
        if cert is None:
            age_of_account = (as_of - a.created).days if a.created else freq + 1
            if age_of_account > freq:
                out.append(Finding("UAR-06", "high" if priv else "medium", a.system, a.account,
                                   a.employee_id or f"owner {a.service_owner}",
                                   f"never certified ({'privileged' if priv else 'standard'}, due every {freq} days)"
                                   + ("; service accounts were not in any campaign" if a.service_owner else "")))
        elif (as_of - cert[0]).days > freq:
            out.append(Finding("UAR-06", "high" if priv else "medium", a.system, a.account, a.employee_id or "-",
                               f"last certified {cert[0]} ({(as_of - cert[0]).days} days ago, limit {freq})"))

    # UAR-04 SoD, per person across systems
    sod: dict[str, set[tuple[str, str]]] = {}
    for eid, ents in sorted(held.items()):
        for rule in cat["sod_rules"]:
            a_side, b_side = tuple(rule["a"]), tuple(rule["b"])
            if a_side in ents and b_side in ents:
                sod.setdefault(eid, set()).update({a_side, b_side})
                who = f"{eid} {hr[eid]['first_name']} {hr[eid]['last_name']}"
                where = a_side[0] if a_side[0] == b_side[0] else f"{a_side[0]}+{b_side[0]}"
                out.append(Finding("UAR-04", "high", where, who, eid,
                                   f"{rule['id']} {a_side[0]}:{a_side[1]} + {b_side[0]}:{b_side[1]} ({rule['why']})"))

    # UAR-07 review quality
    acct_owner = {(a.system, a.account): a.employee_id for a in accounts}
    for dec in certs["decisions"]:
        if dec["reviewer"] == acct_owner.get((dec["system"], dec["account"])):
            out.append(Finding("UAR-07", "medium", dec["system"], dec["account"], dec["reviewer"],
                               f"self-certification in {dec['campaign']}: reviewer approved their own access"))
    for s in certs["sessions"]:
        items = [x for x in certs["decisions"] if x["campaign"] == s["campaign"] and x["reviewer"] == s["reviewer"]]
        if len(items) >= 3 and all(x["decision"] == "keep" for x in items) \
                and s["seconds"] / len(items) < cat["rubber_stamp_seconds_per_item"]:
            out.append(Finding("UAR-07", "medium", "review", s["campaign"], s["reviewer"],
                               f"rubber-stamp risk: reviewer {s['reviewer']} kept all {len(items)} items in {s['seconds']} s "
                               f"({s['seconds'] / len(items):.0f} s per item)"))

    out.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.code, f.system, f.account))
    return Result(as_of, accounts, out, noted, sod)


# ---- certification sheets ---------------------------------------------------------------

def reviewer_for(a: Account, data: dict) -> str:
    """People: their manager. Service and orphan accounts: the system owner. Never the account owner."""
    hr, cat = data["hr"], data["catalog"]
    owner = cat["systems"][a.system]["owner"]
    p = hr.get(a.employee_id) if a.employee_id else None
    if p and p["manager_id"] and p["manager_id"] != p["employee_id"]:
        return p["manager_id"]
    if owner == a.employee_id:
        return hr[owner]["manager_id"] or owner
    return owner


def recommendation(codes: set[str]) -> str:
    if codes & {"UAR-01", "UAR-02", "UAR-05"}:
        return "REVOKE"
    if codes & {"UAR-03", "UAR-04", "UAR-06"}:
        return "REVIEW"
    return "KEEP"


def certification_sheets(data: dict, result: Result) -> dict[str, list[dict]]:
    """One sheet per reviewer: every in-scope account with flags and a blank decision column."""
    by_acct: dict[tuple[str, str], set[str]] = {}
    for f in result.findings:
        if f.code != "UAR-04":
            by_acct.setdefault((f.system, f.account), set()).add(f.code)
    sheets: dict[str, list[dict]] = {}
    for a in result.accounts:
        if a.excluded or not a.active:
            continue
        codes = set(by_acct.get((a.system, a.account), set()))
        conflicting = result.sod.get(a.employee_id or "", set())
        if any((a.system, e) in conflicting for e in a.entitlements):
            codes.add("UAR-04")
        codes.discard("UAR-07")
        sheets.setdefault(reviewer_for(a, data), []).append({
            "system": a.system, "account": a.account,
            "owner": a.employee_id or (f"service:{a.service_owner}" if a.service_owner else "UNKNOWN"),
            "entitlements": ";".join(a.entitlements),
            "privileged": "Y" if is_privileged(a, data["catalog"]) else "N",
            "last_used": str(a.last_used or ""), "flags": ";".join(sorted(codes)),
            "recommended": recommendation(codes), "decision": "", "reviewer_comment": "",
        })
    return dict(sorted(sheets.items()))


# ---- evidence pack ----------------------------------------------------------------------

def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def completeness(data: dict, result: Result) -> dict:
    """Population counts per system, so the reviewer can reconcile with the source system's own total."""
    out = {}
    for sysname, meta in data["extracts"].items():
        if sysname == "HR":
            out[sysname] = {"rows": len(data["hr"]), **{k: meta[k] for k in ("extracted_at", "method")}}
            continue
        rows = [a for a in result.accounts if a.system == sysname]
        out[sysname] = {"rows": len(rows), "active": sum(a.active for a in rows),
                        "excluded_builtin": [a.account for a in rows if a.excluded],
                        "in_review_scope": sum(a.active and not a.excluded for a in rows),
                        **{k: meta[k] for k in ("extracted_at", "method")}}
    return out


def write_evidence_pack(data: dict, result: Result, out_dir: Path) -> Path:
    out_dir = Path(out_dir)
    (out_dir / "population").mkdir(parents=True, exist_ok=True)
    (out_dir / "sheets").mkdir(exist_ok=True)
    for meta in data["extracts"].values():
        shutil.copyfile(data["folder"] / meta["file"], out_dir / "population" / meta["file"])
    for name in ("role_catalog.json", "certifications.json", "extracts.json"):
        shutil.copyfile(data["folder"] / name, out_dir / "population" / name)
    (out_dir / "findings.json").write_text(json.dumps(
        {"as_of": str(result.as_of), "findings": [asdict(f) for f in result.findings],
         "covered_by_exception": result.noted}, indent=2), encoding="utf-8")
    (out_dir / "completeness.json").write_text(json.dumps(completeness(data, result), indent=2), encoding="utf-8")
    for reviewer, rows in certification_sheets(data, result).items():
        with (out_dir / "sheets" / f"certify-{reviewer}.csv").open("w", encoding="utf-8", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
    files = sorted(p for p in out_dir.rglob("*") if p.is_file() and p.name != "manifest.sha256")
    lines = [f"{sha256_file(p)}  {p.relative_to(out_dir).as_posix()}" for p in files]
    manifest = out_dir / "manifest.sha256"
    manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return manifest


def verify_manifest(out_dir: Path) -> list[str]:
    """Return problems: files whose hash changed, files missing, files added after the manifest."""
    out_dir = Path(out_dir)
    problems, listed = [], set()
    for line in (out_dir / "manifest.sha256").read_text(encoding="utf-8").splitlines():
        digest, rel = line.split("  ", 1)
        listed.add(rel)
        p = out_dir / rel
        if not p.exists():
            problems.append(f"MISSING {rel}")
        elif sha256_file(p) != digest:
            problems.append(f"CHANGED {rel}")
    for p in out_dir.rglob("*"):
        rel = p.relative_to(out_dir).as_posix()
        if p.is_file() and rel != "manifest.sha256" and rel not in listed:
            problems.append(f"ADDED {rel}")
    return sorted(problems)


def main(argv: list[str]) -> int:
    data = load()
    result = review(data)
    in_scope = [a for a in result.accounts if not a.excluded]
    print(f"UAR as of {result.as_of}: {len(data['hr'])} people, {len(in_scope)} accounts in 3 systems "
          f"({sum(a.excluded for a in result.accounts)} built-in excluded), {len(result.findings)} findings")
    for f in result.findings:
        print(f"  {f.severity:<8} {f.code}  {f.system:<8} {f.account:<28} {f.message}")
    for n in result.noted:
        print(f"  noted    {n}")
    sheets = certification_sheets(data, result)
    print("certification sheets: " + ", ".join(f"{r} ({len(rows)} rows)" for r, rows in sheets.items()))
    if "--out" in argv:
        manifest = write_evidence_pack(data, result, Path(argv[argv.index("--out") + 1]))
        print(f"evidence pack written; manifest {manifest} ; verify -> {verify_manifest(manifest.parent) or 'OK'}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
