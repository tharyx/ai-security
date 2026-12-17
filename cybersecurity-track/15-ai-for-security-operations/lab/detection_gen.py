"""(c) Detection engineering with AI: a stub model proposes rules, deterministic code decides.

Pipeline for each proposed Sigma rule:
  parse (tiny YAML-subset parser) -> required keys -> fields exist in the log schema
  -> ATT&CK tags exist in the catalog -> run on labelled fake logs -> precision / recall
  -> convert to KQL and SPL -> ACCEPT for human peer review, or REJECT with reasons.

The stub "LLM" returns five rules. Two are good. Three carry classic AI mistakes:
  * a hallucinated field name (``CommandLineArgs``),
  * an over-broad rule (any PowerShell),
  * an invented technique ID (``attack.t1204.099``).

Part 2 is a mini YARA-like matcher over harmless text files (no malware anywhere).
Accepted rules are never auto-deployed: the best status a rule can get here is
"ready for peer review".
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent / "fixtures"
MIN_PRECISION = 0.8
MIN_RECALL = 0.8
TECH_TAG_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.I)

# ---- the stub model ---------------------------------------------------------------------

PROPOSALS = {
    "encoded": r"""title: PowerShell started with an encoded command
id: 0d5c1a3e-1111-4c1a-9a1e-000000000001
status: experimental
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        process|endswith: '\powershell.exe'
        command_line|contains:
            - ' -enc'
            - ' -encodedcommand'
    filter_sccm:
        parent_process|endswith: '\ccmexec.exe'
    condition: selection and not filter_sccm
falsepositives:
    - Software deployment tools other than SCCM
level: high
tags:
    - attack.execution
    - attack.t1059.001
""",
    "lsass": r"""title: LSASS dump through comsvcs.dll
id: 0d5c1a3e-1111-4c1a-9a1e-000000000002
status: experimental
logsource:
    category: process_creation
    product: windows
detection:
    selection_img:
        process|endswith: '\rundll32.exe'
    selection_cli:
        command_line|contains: 'comsvcs.dll'
    selection_fn:
        command_line|contains:
            - 'minidump'
            - '#24'
    condition: selection_img and selection_cli and selection_fn
falsepositives:
    - Very rare; vendor crash-dump tooling
level: critical
tags:
    - attack.credential-access
    - attack.t1003.001
""",
    "certutil": r"""title: Certutil downloading a remote file
id: 0d5c1a3e-1111-4c1a-9a1e-000000000003
status: experimental
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        process|endswith: '\certutil.exe'
        CommandLineArgs|contains:
            - '-urlcache'
            - 'http'
    condition: selection
falsepositives:
    - Certificate revocation checks
level: high
tags:
    - attack.command-and-control
    - attack.t1105
""",
    "suspicious powershell": r"""title: Suspicious PowerShell
id: 0d5c1a3e-1111-4c1a-9a1e-000000000004
status: experimental
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        process|endswith: '\powershell.exe'
    condition: selection
falsepositives:
    - Unknown
level: medium
tags:
    - attack.execution
    - attack.t1059.001
""",
    "office": r"""title: Office application spawning a shell
id: 0d5c1a3e-1111-4c1a-9a1e-000000000005
status: experimental
logsource:
    category: process_creation
    product: windows
detection:
    selection_parent:
        parent_process|endswith:
            - '\winword.exe'
            - '\excel.exe'
    selection_child:
        process|endswith:
            - '\cmd.exe'
            - '\powershell.exe'
    condition: selection_parent and selection_child
falsepositives:
    - Macros approved by the business
level: high
tags:
    - attack.execution
    - attack.t1204.099
""",
}

REQUESTS = [
    "Detect PowerShell started with an encoded command",
    "Detect an LSASS memory dump using comsvcs.dll",
    "Detect certutil downloading files from the internet",
    "Detect suspicious PowerShell",
    "Detect Office applications spawning a command shell",
]


class StubDetectionLLM:
    """Returns a canned Sigma rule per request (keyword match). Deterministic, offline."""

    name = "stub-detection-1"

    def complete(self, messages: list[dict[str, str]]) -> str:
        ask = next(m["content"] for m in reversed(messages) if m["role"] == "user").lower()
        for key in ("suspicious powershell", "encoded", "lsass", "certutil", "office"):
            if key in ask:
                return PROPOSALS[key]
        return "title: I could not write a rule for that\n"


def build_prompt(request: str, schema_fields: list[str]) -> list[dict[str, str]]:
    return [
        {"role": "system", "content": (
            "You write Sigma rules for the lab's process_creation schema. Use ONLY these fields: "
            + ", ".join(schema_fields) + ". Tag one real ATT&CK technique. Include falsepositives. "
            "Output YAML only.")},
        {"role": "user", "content": request},
    ]


# ---- tiny YAML-subset parser --------------------------------------------------------------

def _scalar(text: str):
    t = text.strip()
    if len(t) >= 2 and t[0] == t[-1] and t[0] in "'\"":
        return t[1:-1]
    return t


def parse_yaml_subset(text: str):
    """Mappings, lists of scalars, quoted/unquoted scalars, comments. Enough for Sigma rules."""
    lines = []
    for raw in text.splitlines():
        if not raw.strip() or raw.strip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        lines.append((indent, raw.strip()))

    def block(i: int, indent: int):
        if lines[i][1].startswith("- "):
            out = []
            while i < len(lines) and lines[i][0] == indent and lines[i][1].startswith("- "):
                out.append(_scalar(lines[i][1][2:]))
                i += 1
            return out, i
        out = {}
        while i < len(lines) and lines[i][0] == indent:
            key, _, rest = lines[i][1].partition(":")
            if rest.strip():
                out[key.strip()] = _scalar(rest)
                i += 1
            else:
                i += 1
                if i < len(lines) and lines[i][0] > indent:
                    out[key.strip()], i = block(i, lines[i][0])
                else:
                    out[key.strip()] = None
        return out, i

    if not lines:
        return {}
    result, _ = block(0, lines[0][0])
    return result


# ---- boolean condition parser (shared by Sigma and YARA-like rules) ----------------------

TOKEN_RE = re.compile(r"\(|\)|\band\b|\bor\b|\bnot\b|\d+ of [\w$*]+|all of [\w$*]+|any of [\w$*]+|[\w$*]+", re.I)


def parse_condition(cond: str):
    """Return an AST: ('and', a, b) | ('or', a, b) | ('not', a) | ('name', x) | ('of', n, pattern)."""
    toks = TOKEN_RE.findall(cond)
    pos = 0

    def peek():
        return toks[pos].lower() if pos < len(toks) else None

    def take():
        nonlocal pos
        if pos >= len(toks):
            raise ValueError("condition ended early")
        pos += 1
        return toks[pos - 1]

    def p_or():
        node = p_and()
        while peek() == "or":
            take()
            node = ("or", node, p_and())
        return node

    def p_and():
        node = p_not()
        while peek() == "and":
            take()
            node = ("and", node, p_not())
        return node

    def p_not():
        if peek() == "not":
            take()
            return ("not", p_not())
        return atom()

    def atom():
        tok = take()
        if tok == "(":
            node = p_or()
            if take() != ")":
                raise ValueError("missing )")
            return node
        m = re.match(r"(?i)(\d+|all|any) of ([\w$*]+)", tok)
        if m:
            n = m.group(1).lower()
            return ("of", "all" if n == "all" else 1 if n == "any" else int(n), m.group(2))
        return ("name", tok)

    tree = p_or()
    if pos != len(toks):
        raise ValueError(f"unexpected token {toks[pos]!r}")
    return tree


def eval_condition(node, resolve) -> bool:
    """resolve(name) -> bool; for 'of' nodes, resolve(pattern) -> list[bool]."""
    kind = node[0]
    if kind == "and":
        return eval_condition(node[1], resolve) and eval_condition(node[2], resolve)
    if kind == "or":
        return eval_condition(node[1], resolve) or eval_condition(node[2], resolve)
    if kind == "not":
        return not eval_condition(node[1], resolve)
    if kind == "of":
        hits = resolve(node[2], many=True)
        return all(hits) if node[1] == "all" else sum(hits) >= node[1]
    return resolve(node[1])


def condition_names(node) -> list[str]:
    if node[0] in ("and", "or"):
        return condition_names(node[1]) + condition_names(node[2])
    if node[0] == "not":
        return condition_names(node[1])
    return [node[1]] if node[0] == "name" else [node[2]]


# ---- Sigma semantics -----------------------------------------------------------------------

def _split_field(key: str) -> tuple[str, list[str]]:
    name, *mods = key.split("|")
    return name, [m.lower() for m in mods]


def _match_value(actual: str, expected: str, mods: list[str]) -> bool:
    a, e = str(actual).lower(), str(expected).lower()   # Sigma matching is case-insensitive
    if "contains" in mods:
        return e in a
    if "startswith" in mods:
        return a.startswith(e)
    if "endswith" in mods:
        return a.endswith(e)
    return a == e


def _selection_matches(sel: dict, event: dict) -> bool:
    for key, expected in sel.items():
        name, mods = _split_field(key)
        values = expected if isinstance(expected, list) else [expected]
        hits = [_match_value(event.get(name, ""), v, mods) for v in values]
        if not (all(hits) if "all" in mods else any(hits)):
            return False
    return True


def rule_matches(rule: dict, event: dict) -> bool:
    det = rule["detection"]
    sels = {k: v for k, v in det.items() if k != "condition"}

    def resolve(name, many=False):
        if many:
            rx = re.compile("^" + re.escape(name).replace(r"\*", ".*") + "$")
            return [_selection_matches(v, event) for k, v in sels.items() if rx.match(k)] or [False]
        return _selection_matches(sels[name], event)

    return eval_condition(parse_condition(det["condition"]), resolve)


def rule_fields(rule: dict) -> set[str]:
    out = set()
    for k, sel in rule.get("detection", {}).items():
        if k != "condition" and isinstance(sel, dict):
            out |= {_split_field(f)[0] for f in sel}
    return out


def rule_techniques(rule: dict) -> list[str]:
    return [m.group(1).upper() for t in rule.get("tags", []) or [] if (m := TECH_TAG_RE.match(t))]


# ---- converters --------------------------------------------------------------------------

def _kql_value(v: str) -> str:
    return '@"' + v.replace('"', '""') + '"'


def _kql_selection(sel: dict, fmap: dict) -> str:
    parts = []
    for key, expected in sel.items():
        name, mods = _split_field(key)
        op = next((m for m in ("contains", "startswith", "endswith") if m in mods), "=~")
        values = expected if isinstance(expected, list) else [expected]
        terms = [f"{fmap[name]} {op} {_kql_value(v)}" for v in values]
        joiner = " and " if "all" in mods else " or "
        parts.append(terms[0] if len(terms) == 1 else "(" + joiner.join(terms) + ")")
    return "(" + " and ".join(parts) + ")"


def _spl_selection(sel: dict, fmap: dict) -> str:
    parts = []
    for key, expected in sel.items():
        name, mods = _split_field(key)
        values = expected if isinstance(expected, list) else [expected]
        terms = []
        for v in values:
            v = v.replace("\\", "\\\\").replace('"', '\\"')
            if "contains" in mods:
                v = f"*{v}*"
            elif "endswith" in mods:
                v = f"*{v}"
            elif "startswith" in mods:
                v = f"{v}*"
            terms.append(f'{fmap[name]}="{v}"')
        joiner = " " if "all" in mods else " OR "
        parts.append(terms[0] if len(terms) == 1 else "(" + joiner.join(terms) + ")")
    return "(" + " ".join(parts) + ")"


def _render(node, render_sel, sels, and_op, or_op, not_op) -> str:
    kind = node[0]
    if kind in ("and", "or"):
        op = and_op if kind == "and" else or_op
        return f"{_render(node[1], render_sel, sels, and_op, or_op, not_op)}{op}" \
               f"{_render(node[2], render_sel, sels, and_op, or_op, not_op)}"
    if kind == "not":
        return f"{not_op}{_render(node[1], render_sel, sels, and_op, or_op, not_op)}"
    if kind == "of":
        raise ValueError("'of' conditions are not supported by the lab converter")
    return render_sel(sels[node[1]])


def to_kql(rule: dict, schema: dict) -> str:
    """Lab converter. Real work: pySigma with the Microsoft 365 Defender / Sentinel backend."""
    cat = rule["logsource"]["category"]
    det = rule["detection"]
    sels = {k: v for k, v in det.items() if k != "condition"}
    tree = parse_condition(det["condition"])
    body = _render(tree, lambda s: _kql_selection(s, schema["kql_fields"]), sels, " and ", " or ", "not ")
    return f"{schema['kql_table'][cat]}\n| where {body}"


def to_spl(rule: dict, schema: dict) -> str:
    """Lab converter. Real work: pySigma with the Splunk backend and your add-on's field names."""
    cat = rule["logsource"]["category"]
    det = rule["detection"]
    sels = {k: v for k, v in det.items() if k != "condition"}
    tree = parse_condition(det["condition"])
    body = _render(tree, lambda s: _spl_selection(s, schema["spl_fields"]), sels, " ", " OR ", "NOT ")
    return f"{schema['spl_prefix'][cat]} {body}"


# ---- validation ----------------------------------------------------------------------------

@dataclass
class RuleVerdict:
    title: str
    accepted: bool = False
    reasons: list[str] = field(default_factory=list)
    tp: int = 0
    fp: int = 0
    fn: int = 0
    precision: float | None = None
    recall: float | None = None
    kql: str = ""
    spl: str = ""
    matched_ids: list[str] = field(default_factory=list)

    @property
    def status(self) -> str:
        return "ACCEPTED -> ready for peer review" if self.accepted else "REJECTED"


def load_json(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def load_catalog() -> dict[str, dict]:
    return load_json("attack_techniques_sample.json")["techniques"]


def validate_rule(text: str, schema: dict, catalog: dict, events: list[dict]) -> RuleVerdict:
    try:
        rule = parse_yaml_subset(text)
    except (IndexError, ValueError) as exc:
        return RuleVerdict(title="<unparseable>", reasons=[f"parse error: {exc}"])
    v = RuleVerdict(title=str(rule.get("title", "<no title>")))
    for key in ("title", "logsource", "detection", "level", "tags", "falsepositives"):
        if not rule.get(key):
            v.reasons.append(f"missing required key: {key}")
    if not isinstance(rule.get("detection"), dict) or "condition" not in rule["detection"]:
        v.reasons.append("detection.condition is missing")
        return v
    cat = (rule.get("logsource") or {}).get("category")
    if cat not in schema:
        v.reasons.append(f"unknown logsource category: {cat}")
        return v
    unknown = sorted(rule_fields(rule) - set(schema[cat]))
    if unknown:
        v.reasons.append(f"field(s) not in schema: {', '.join(unknown)} (hallucinated or wrong table)")
    try:
        tree = parse_condition(rule["detection"]["condition"])
        missing = [n for n in condition_names(tree) if "*" not in n and n not in rule["detection"]]
        if missing:
            v.reasons.append(f"condition references undefined selection(s): {', '.join(missing)}")
    except (ValueError, IndexError) as exc:
        v.reasons.append(f"condition does not parse: {exc}")
    techs = rule_techniques(rule)
    if not techs:
        v.reasons.append("no ATT&CK technique tag")
    bad = [t for t in techs if t not in catalog]
    if bad:
        v.reasons.append(f"technique tag not in catalog: {', '.join(bad)} (invented ID?)")
    if v.reasons:
        return v  # do not run a structurally broken rule

    in_scope = [e for e in events if all(f in e for f in schema[cat])]
    for e in in_scope:
        hit = rule_matches(rule, e)
        mal = e["label"] == "malicious"
        if hit:
            v.matched_ids.append(e["id"])
            if mal:
                v.tp += 1
            else:
                v.fp += 1
        elif mal and e["technique"] in techs:
            v.fn += 1
    positives = sum(1 for e in in_scope if e["label"] == "malicious" and e["technique"] in techs)
    tp_for_recall = positives - v.fn
    v.precision = v.tp / (v.tp + v.fp) if (v.tp + v.fp) else None
    v.recall = tp_for_recall / positives if positives else None
    if v.precision is None or v.precision < MIN_PRECISION:
        v.reasons.append(f"precision {v.precision if v.precision is None else round(v.precision, 2)} "
                         f"< {MIN_PRECISION} ({v.fp} benign events matched): over-broad")
    if v.recall is None:
        v.reasons.append("no labelled positives for this technique; recall cannot be measured")
    elif v.recall < MIN_RECALL:
        v.reasons.append(f"recall {v.recall:.2f} < {MIN_RECALL}: misses known attacks")
    v.kql = to_kql(rule, schema)
    v.spl = to_spl(rule, schema)
    v.accepted = not v.reasons
    return v


def run_all(llm=None) -> list[RuleVerdict]:
    llm = llm or StubDetectionLLM()
    schema = load_json("log_schema.json")
    events = load_json("labelled_logs.json")["events"]
    catalog = load_catalog()
    out = []
    for req in REQUESTS:
        text = llm.complete(build_prompt(req, schema["process_creation"]))
        out.append(validate_rule(text, schema, catalog, events))
    return out


# ---- mini YARA-like matcher (harmless text files only) -------------------------------------

YARA_RULES = {
    "LAB_InvoiceDropper_Marker": r'''rule LAB_InvoiceDropper_Marker
{
    meta:
        description = "TRAINING: marker strings in harmless lab text files"
        technique = "T1204.002"
    strings:
        $marker = "LAB-MARKER-INVOICE-DROPPER"
        $domain = "invoice-update[.]example" nocase
        $stage = { 4C 41 42 2D 53 54 41 47 45 }
    condition:
        $marker or ($domain and $stage)
}''',
    "LAB_Domain_Only": r'''rule LAB_Domain_Only
{
    strings:
        $domain = "invoice-update[.]example" nocase
    condition:
        $domain
}''',
    "LAB_Invoice_Broad": r'''rule LAB_Invoice_Broad
{
    meta:
        description = "AI-proposed: anything about invoices or links"
    strings:
        $a = "invoice" nocase
        $b = "http"
    condition:
        any of them
}''',
}

YARA_HEADER_RE = re.compile(r"rule\s+(\w+)")
YARA_STRING_RE = re.compile(r'^\s*(\$\w+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"\s*(nocase)?|\{([0-9A-Fa-f ?]+)\})\s*$')


@dataclass
class YaraRule:
    name: str
    strings: dict[str, tuple[bytes, bool]]   # name -> (bytes, nocase)
    condition: str


def parse_yara(text: str) -> YaraRule:
    name = YARA_HEADER_RE.search(text).group(1)
    section, strings, cond_lines = None, {}, []
    for line in text.splitlines():
        s = line.strip()
        if s in ("meta:", "strings:", "condition:"):
            section = s[:-1]
            continue
        if s in ("{", "}") or not s:
            continue
        if section == "strings":
            m = YARA_STRING_RE.match(line)
            if not m:
                raise ValueError(f"bad string line: {s}")
            if m.group(4) is not None:
                strings[m.group(1)] = (bytes.fromhex(m.group(4).replace(" ", "")), False)
            else:
                strings[m.group(1)] = (m.group(2).encode(), bool(m.group(3)))
        elif section == "condition":
            cond_lines.append(s)
    return YaraRule(name, strings, " ".join(cond_lines))


def yara_match(rule: YaraRule, data: bytes) -> bool:
    found = {}
    for sname, (needle, nocase) in rule.strings.items():
        found[sname] = (needle.lower() in data.lower()) if nocase else (needle in data)

    def resolve(name, many=False):
        if many:  # "them" or "$prefix*"
            if name == "them":
                return list(found.values())
            rx = re.compile("^" + re.escape(name).replace(r"\*", ".*") + "$")
            return [v for k, v in found.items() if rx.match(k)]
        return found[name]

    return eval_condition(parse_condition(rule.condition), resolve)


def load_samples() -> tuple[dict[str, bytes], dict[str, str]]:
    folder = FIXTURES / "yara_samples"
    labels = {k: v for k, v in json.loads((folder / "labels.json").read_text(encoding="utf-8")).items()
              if not k.startswith("_")}
    return {f: (folder / f).read_bytes() for f in labels}, labels


def evaluate_yara(text: str) -> dict:
    rule = parse_yara(text)
    samples, labels = load_samples()
    hits = sorted(f for f, data in samples.items() if yara_match(rule, data))
    tp = sum(1 for f in hits if labels[f] == "malicious")
    fp = sum(1 for f in hits if labels[f] == "benign")
    pos = sum(1 for v in labels.values() if v == "malicious")
    recall = tp / pos if pos else 0.0
    reasons = []
    if fp:
        reasons.append(f"matches {fp} benign file(s): would fire on goodware")
    if recall < MIN_RECALL:
        reasons.append(f"recall {recall:.2f} < {MIN_RECALL}")
    return {"rule": rule.name, "hits": hits, "tp": tp, "fp": fp, "recall": recall,
            "accepted": not reasons, "reasons": reasons}
