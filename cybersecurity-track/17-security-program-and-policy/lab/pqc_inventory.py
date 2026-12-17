"""Post-quantum migration planner: crypto inventory -> scored, wave-based roadmap.

score = quantum risk (0-5) x data shelf-life weight (1-5) x exposure weight (1-2)
Mosca check: shelf life (x) + migration time (y) > years until a cryptographically relevant
quantum computer (z, a PLANNING ASSUMPTION, not a prediction) means you are already late.

Teaching model only. The weights are ours, not from NIST. Every system is FAKE.

    python cybersecurity-track/17-security-program-and-policy/lab/pqc_inventory.py
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "crypto_inventory.json"

QUANTUM_VULNERABLE = ("RSA", "ECDHE", "ECDH", "ECDSA", "DH-", "X25519", "ED25519")
PQC_OR_HYBRID = ("MLKEM", "ML-KEM", "ML-DSA", "SLH-DSA")
EFFORT_YEARS = {1: 0.5, 2: 1, 3: 2, 4: 3, 5: 5}
EXPOSURE_WEIGHT = {"internet": 2, "third_party": 2, "internal": 1}
TARGET = {
    "key_exchange": "hybrid ML-KEM-768 + X25519 (FIPS 203)",
    "key_wrap": "ML-KEM based key wrapping in KMS/HSM (ask vendor)",
    "signature": "ML-DSA (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots",
    "symmetric": "AES-256",
    "hash": "SHA-256 or stronger (no change)",
}


@dataclass
class Assessment:
    id: str
    system: str
    algorithm: str
    quantum_risk: int
    shelf_weight: int
    exposure_weight: int
    score: int
    mosca_late: bool
    wave: str
    target: str
    notes: list[str] = field(default_factory=list)
    effort: int = 1


def quantum_risk(use: str, algorithm: str) -> int:
    alg = algorithm.upper()
    if any(p in alg for p in PQC_OR_HYBRID):
        return 0
    if use in ("key_exchange", "key_wrap") and alg.startswith(QUANTUM_VULNERABLE):
        return 5      # harvest now, decrypt later: recorded traffic and wrapped keys fall retroactively
    if use == "signature" and alg.startswith(QUANTUM_VULNERABLE):
        return 3      # forgery becomes possible later; past signatures are not "decrypted"
    if use == "symmetric":
        return 1 if "128" in alg else 0
    return 0          # hashes such as SHA-256: keep


def shelf_weight(years: float) -> int:
    for limit, w in ((1, 1), (5, 2), (10, 3), (20, 4)):
        if years < limit:
            return w
    return 5


def classically_weak(algorithm: str) -> bool:
    a = algorithm.upper()
    return a in ("RSA-1024", "DH-MODP-1024") or a.endswith("-1024")


def assess(item: dict, years_to_crqc: float) -> Assessment:
    q = quantum_risk(item["use"], item["algorithm"])
    s = shelf_weight(item["shelf_life_years"])
    e = EXPOSURE_WEIGHT[item["exposure"]]
    score = q * s * e
    mosca = q > 0 and item["shelf_life_years"] + EFFORT_YEARS[item["effort"]] > years_to_crqc
    if q == 0:
        wave = "none"
    elif (mosca and q >= 3) or score >= 30:
        wave = "Wave 1 (start now)"
    elif score >= 12:
        wave = "Wave 2 (plan, next 12-24 months)"
    else:
        wave = "Wave 3 (with normal refresh)"
    notes = []
    if classically_weak(item["algorithm"]):
        notes.append("weak TODAY: fix now, regardless of quantum")
    if not item.get("agile", True):
        notes.append("hard-coded algorithm: fix crypto agility first")
    if q > 0 and not item.get("vendor_pqc_ready", False):
        notes.append("vendor: ask for PQC roadmap, dates and hybrid support")
    if q == 0 and any(p in item["algorithm"].upper() for p in PQC_OR_HYBRID):
        notes.append("already hybrid PQC: monitor")
    return Assessment(item["id"], item["system"], item["algorithm"], q, s, e, score, mosca, wave,
                      TARGET[item["use"]] if q else "keep", notes, item["effort"])


def roadmap(data: dict) -> list[Assessment]:
    z = data["years_to_crqc_assumption"]
    rows = [assess(i, z) for i in data["items"]]
    wave_order = {"Wave 1": 0, "Wave 2": 1, "Wave 3": 2, "none": 3}
    return sorted(rows, key=lambda a: (wave_order[a.wave.split(" (")[0]], -a.score, a.effort, a.id))


def to_cbom(data: dict) -> dict:
    """A small CBOM in the shape of CycloneDX 1.6 cryptographic assets (simplified; check the spec)."""
    prim = {"key_exchange": "kem", "key_wrap": "pke", "signature": "signature",
            "symmetric": "block-cipher", "hash": "hash"}
    comps = []
    for i in data["items"]:
        q = quantum_risk(i["use"], i["algorithm"])
        comps.append({
            "type": "cryptographic-asset",
            "bom-ref": i["id"],
            "name": i["algorithm"],
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {"primitive": prim[i["use"]],
                                        "nistQuantumSecurityLevel": 0 if q >= 3 else None},
            },
            "properties": [{"name": "system", "value": i["system"]},
                           {"name": "owner", "value": i["owner"]}],
        })
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": comps}


def load(path: Path = FIXTURE) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    data = load()
    print(f"assumption: CRQC in {data['years_to_crqc_assumption']} years (planning input, not a forecast)")
    print(f"{'ID':<4} {'wave':<33} {'score':>5}  {'Q':>1} {'S':>1} {'E':>1} {'Mosca':<5} {'algorithm':<15} system")
    for a in roadmap(data):
        print(f"{a.id:<4} {a.wave:<33} {a.score:>5}  {a.quantum_risk} {a.shelf_weight} {a.exposure_weight} "
              f"{'LATE' if a.mosca_late else '-':<5} {a.algorithm:<15} {a.system}")
        for n in a.notes:
            print(f"{'':<6}- {n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
