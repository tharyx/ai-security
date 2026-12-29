"""Check an AI bill of materials (AIBOM) against CERT-In's minimum AIBOM elements.

    EDUCATIONAL TOOL. Source: CERT-In, "Technical Guidelines on SBOM, QBOM & CBOM, AIBOM and HBOM",
    Version 2.0 dated 09.07.2025, section 9 (Table 10 lists 19 minimum AIBOM elements; 9.4 gives
    recommendations). Element names are CERT-In's; descriptions here are our own short words.
    Check the current version on https://www.cert-in.org.in/ before relying on it.

Input: a CycloneDX-shaped JSON document with one or more "machine-learning-model" components.
WHERE each element is looked for is a LAB CHOICE (CERT-In does not prescribe field paths): we use
CycloneDX 1.6 modelCard fields where one exists and an "aibom:" property otherwise. This is not
validated against the official CycloneDX schema; for real work generate the BOM with a maintained
tool and validate it with the CycloneDX tooling (verify field names at https://cyclonedx.org).

What it checks
    * all 19 minimum elements are present and non-empty, for every model component
    * quality: pinned versions (no "latest", "*", "^1.2"), a SHA-256 hash on the model, datasets
      with name AND version, metrics with values, a vulnerabilities list that exists (empty = "none
      known", absent = "never assessed"), a signature/attestation reference
    * requirement level: CERT-In 9.4.1.2 / 9.4.1.4 say AI solutions supplied to government, public
      sector and essential-services organizations MUST carry an AIBOM with these elements -> FAIL;
      for other buyers the guideline says SHOULD (9.4.1.1) -> WARN
    * VEX statements (9.4.1.6): status must be one of CERT-In's four categories; "affected" needs a
      recommended action, "fixed" a fixed version; every listed vulnerability needs a statement
    * freshness (9.4.1.13): the AIBOM must describe the model version that is actually deployed

Usage:
    python 08-ai-compliance/lab/certin_aibom_check.py 08-ai-compliance/lab/fixtures/aibom_vendor_claims_triage.cdx.json \
        --vex 08-ai-compliance/lab/fixtures/aibom_vex.json --deployed claims-triage=2.1.0
"""

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

MUST_BUYERS = {"government", "public_sector", "essential_services"}
VEX_STATUSES = {"not_affected", "affected", "fixed", "under_investigation"}
FLOATING = re.compile(r"^(latest|\*|main|master|head|)$|^[\^~><=]", re.I)
HEX64 = re.compile(r"^[0-9a-f]{64}$")

# CERT-In Table 10, in the guideline's order. Value: our short description.
ELEMENTS = {
    "Model Name": "official name of the model",
    "Model Version": "the exact version, so changes are traceable",
    "Model Type": "what kind of model (text generation, image classifier, ...)",
    "Model Developer": "who developed the model",
    "Model Licensing Information": "licences of the model and its components",
    "Software Dependencies": "libraries, frameworks and runtime the model needs",
    "ML Models and Algorithms": "the models and algorithms used inside the system",
    "Model Performance Metrics": "accuracy, precision, recall, F1 and similar",
    "Data Source": "where the training data came from",
    "Data Sets": "the datasets used, with names and versions",
    "Hardware": "compute needed to run it (GPU, memory, storage)",
    "Security Requirements": "encryption and access control protecting model and user data",
    "Input": "what the model accepts",
    "Output": "what the model produces",
    "Intended Usage": "the use cases it is designed for",
    "Out of Scope Usage": "uses it must not be put to",
    "Environmental Impact": "energy and resource use of training and running it",
    "Vulnerabilities": "known weaknesses with severity and advisory references",
    "Attestations": "a digital signature over the model or the AIBOM",
}


@dataclass
class Finding:
    model: str
    element: str
    status: str   # OK, MISSING, WEAK, FAIL, WARN, STALE
    detail: str = ""


@dataclass
class Report:
    bom_serial: str
    supplied_to: str
    findings: list = field(default_factory=list)

    @property
    def must(self) -> bool:
        return self.supplied_to in MUST_BUYERS

    def problems(self) -> list:
        return [f for f in self.findings if f.status != "OK"]

    @property
    def verdict(self) -> str:
        bad = {f.status for f in self.problems()}
        if not bad:
            return "PASS"
        if "STALE" in bad or "FAIL" in bad or (self.must and bad & {"MISSING", "WEAK"}):
            return "FAIL"
        return "WARN"


# ------------------------------------------------------------------ field lookups (lab layout)

def _props(comp: dict) -> dict:
    return {p.get("name"): p.get("value") for p in comp.get("properties", [])}


def _card(comp: dict) -> dict:
    return comp.get("modelCard") or {}


def _params(comp: dict) -> dict:
    return _card(comp).get("modelParameters") or {}


def _considerations(comp: dict) -> dict:
    return _card(comp).get("considerations") or {}


def _deps_of(bom: dict, ref: str) -> list:
    for d in bom.get("dependencies", []):
        if d.get("ref") == ref:
            return d.get("dependsOn", [])
    return []


def _value(bom: dict, comp: dict, element: str):
    """Return what the BOM says for one element (None or empty = missing)."""
    p, params, cons = _props(comp), _params(comp), _considerations(comp)
    lookup = {
        "Model Name": lambda: comp.get("name"),
        "Model Version": lambda: comp.get("version"),
        "Model Type": lambda: params.get("task"),
        "Model Developer": lambda: (comp.get("supplier") or {}).get("name") or comp.get("author"),
        "Model Licensing Information": lambda: [x.get("license", {}).get("id") or x.get("license", {}).get("name")
                                                for x in comp.get("licenses", []) if x.get("license")],
        "Software Dependencies": lambda: _deps_of(bom, comp.get("bom-ref", "")),
        "ML Models and Algorithms": lambda: params.get("architectureFamily") or params.get("modelArchitecture"),
        "Model Performance Metrics": lambda: _card(comp).get("quantitativeAnalysis", {}).get("performanceMetrics"),
        "Data Source": lambda: p.get("aibom:data_source"),
        "Data Sets": lambda: params.get("datasets"),
        "Hardware": lambda: p.get("aibom:hardware"),
        "Security Requirements": lambda: p.get("aibom:security_requirements"),
        "Input": lambda: params.get("inputs"),
        "Output": lambda: params.get("outputs"),
        "Intended Usage": lambda: cons.get("useCases"),
        "Out of Scope Usage": lambda: p.get("aibom:out_of_scope_usage"),
        "Environmental Impact": lambda: cons.get("environmentalConsiderations") or p.get("aibom:environmental_impact"),
        "Vulnerabilities": lambda: bom.get("vulnerabilities"),     # [] is a valid answer; None is not
        "Attestations": lambda: bom.get("signature") or p.get("aibom:attestation"),
    }
    return lookup[element]()


def _present(element: str, value) -> bool:
    if element == "Vulnerabilities":
        return isinstance(value, list)           # an explicit empty list means "none known"
    if isinstance(value, (list, dict)):
        return len(value) > 0 and not (isinstance(value, list) and all(v in (None, "") for v in value))
    return value not in (None, "")


# ------------------------------------------------------------------ checks

def check_aibom(bom: dict, supplied_to: str = None) -> Report:
    """Check every model component. supplied_to overrides metadata property aibom:supplied_to."""
    meta_props = {p.get("name"): p.get("value") for p in bom.get("metadata", {}).get("properties", [])}
    buyer = supplied_to or meta_props.get("aibom:supplied_to") or "unknown"
    rep = Report(bom.get("serialNumber", "?"), buyer)
    models = [c for c in bom.get("components", []) if c.get("type") == "machine-learning-model"]
    if not models:
        rep.findings.append(Finding("-", "Model Name", "FAIL", "no machine-learning-model component in the BOM"))
        return rep
    by_ref = {c.get("bom-ref"): c for c in bom.get("components", [])}
    for m in models:
        name = m.get("name") or m.get("bom-ref", "?")
        for element in ELEMENTS:
            value = _value(bom, m, element)
            if not _present(element, value):
                hint = "absent: never assessed, not 'none'" if element == "Vulnerabilities" else "not in the AIBOM"
                rep.findings.append(Finding(name, element, "MISSING", hint))
                continue
            weak = _quality(element, value, m, by_ref)
            rep.findings.append(Finding(name, element, "WEAK" if weak else "OK", weak))
    return rep


def _quality(element: str, value, model: dict, by_ref: dict) -> str:
    """Return a reason if a present element is too weak to be useful, else ''."""
    if element == "Model Version" and FLOATING.search(str(value)):
        return f"floating version '{value}': cannot tell which model this describes"
    if element == "Software Dependencies":
        floating = [f"{by_ref[r].get('name')}@{by_ref[r].get('version', '')}" for r in value
                    if r in by_ref and FLOATING.search(str(by_ref[r].get("version", "")))]
        unknown = [r for r in value if r not in by_ref]
        if unknown:
            return f"dependency not listed as a component: {', '.join(unknown)}"
        if floating:
            return f"unpinned dependency: {', '.join(floating)}"
    if element == "Data Sets":
        incomplete = [d.get("name", "?") for d in value if not d.get("name") or not d.get("version")]
        if incomplete:
            return f"dataset without name and version: {', '.join(incomplete)}"
    if element == "Model Performance Metrics":
        if any(m.get("value") in (None, "") for m in value):
            return "metric listed without a value"
    if element == "Attestations":
        hashes = [h for h in model.get("hashes", []) if h.get("alg") == "SHA-256" and HEX64.match(h.get("content", ""))]
        if not hashes:
            return "signature reference present, but no SHA-256 hash of the model to bind it to"
    return ""


def check_vex(bom: dict, statements: list) -> list:
    """CERT-In 9.4.1.6 VEX categories. Returns findings (status OK or FAIL)."""
    out = []
    vulns = {v.get("id") for v in bom.get("vulnerabilities") or []}
    seen = set()
    for s in statements:
        vid, status = s.get("vulnerability"), s.get("status")
        seen.add(vid)
        if status not in VEX_STATUSES:
            out.append(Finding(s.get("component", "?"), f"VEX {vid}", "FAIL",
                               f"status '{status}' is not one of {sorted(VEX_STATUSES)}"))
        elif status == "affected" and not s.get("action"):
            out.append(Finding(s.get("component", "?"), f"VEX {vid}", "FAIL", "affected, but no recommended action"))
        elif status == "fixed" and not s.get("fixed_in"):
            out.append(Finding(s.get("component", "?"), f"VEX {vid}", "FAIL", "fixed, but no fixed version named"))
        else:
            out.append(Finding(s.get("component", "?"), f"VEX {vid}", "OK", status))
    for vid in sorted(vulns - seen):
        out.append(Finding("-", f"VEX {vid}", "FAIL", "listed in the AIBOM but has no VEX statement"))
    return out


def check_freshness(bom: dict, deployed: dict) -> list:
    """CERT-In 9.4.1.13: the AIBOM must be updated when a model changes. deployed = {name: version}."""
    out = []
    in_bom = {c.get("name"): c.get("version") for c in bom.get("components", [])
              if c.get("type") == "machine-learning-model"}
    for name, version in sorted(deployed.items()):
        if name not in in_bom:
            out.append(Finding(name, "Deployed version", "STALE", "deployed model is not in the AIBOM at all"))
        elif in_bom[name] != version:
            out.append(Finding(name, "Deployed version", "STALE",
                               f"AIBOM describes {in_bom[name]}, production runs {version}"))
        else:
            out.append(Finding(name, "Deployed version", "OK", f"AIBOM matches deployed {version}"))
    return out


def full_check(bom: dict, vex: list = None, deployed: dict = None, supplied_to: str = None) -> Report:
    rep = check_aibom(bom, supplied_to)
    if vex is not None:
        rep.findings.extend(check_vex(bom, vex))
    if deployed:
        rep.findings.extend(check_freshness(bom, deployed))
    return rep


def render(rep: Report) -> str:
    level = "MUST (9.4.1.2/9.4.1.4)" if rep.must else "SHOULD (9.4.1.1)"
    lines = [f"AIBOM {rep.bom_serial}  supplied to: {rep.supplied_to}  requirement: {level}"]
    element_rows = [f for f in rep.findings if f.element in ELEMENTS and f.model != "-"]
    ok = sum(1 for f in element_rows if f.status == "OK")
    lines.append(f"  minimum elements OK: {ok}/{len(element_rows)} (19 CERT-In elements x each model)")
    for f in rep.problems():
        lines.append(f"  {f.status:8} {f.model:14} {f.element:28} {f.detail}")
    lines.append(f"  VERDICT: {rep.verdict}")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("bom", type=Path)
    ap.add_argument("--vex", type=Path)
    ap.add_argument("--deployed", action="append", default=[], help="name=version of a model in production")
    ap.add_argument("--supplied-to", choices=sorted(MUST_BUYERS | {"private_sector"}))
    args = ap.parse_args(argv)
    bom = json.loads(args.bom.read_text(encoding="utf-8"))
    vex = json.loads(args.vex.read_text(encoding="utf-8")) if args.vex else None
    deployed = dict(d.split("=", 1) for d in args.deployed)
    rep = full_check(bom, vex, deployed, args.supplied_to)
    print(render(rep))
    return 0 if rep.verdict == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
