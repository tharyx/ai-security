"""A tiny, Checkov-like Terraform scanner for the AI-fix-loop lab.

It reads ``.tf`` text with a small HCL-subset parser (blocks, attributes, nested blocks,
lists, heredocs, comments), runs seven checks and prints Checkov-like JSON or SARIF 2.1.0.

    python mini_checkov.py -d fixtures/repo
    python mini_checkov.py -d fixtures/repo -o json
    python mini_checkov.py -d fixtures/repo -o sarif --output-file results.sarif

Check IDs are MODELLED ON Checkov's built-in checks so the output looks familiar. The logic
is simplified, and real Checkov runs hundreds more checks. Verify real IDs and behaviour
with ``checkov --list`` and https://www.checkov.io/.

Suppressions work like Checkov's (verify against the Checkov docs for your version):

* an inline comment inside the resource block: ``#checkov:skip=CKV_AWS_24:reason``.
  The check is reported as SKIPPED, with the reason.
* ``skip-check:`` in ``.checkov.yaml`` (or ``--skip-check``): the check is not run at all,
  so it does NOT appear in the report. That is why a config edit is the quietest way to
  make a scan "green".

The parser is deliberately small: no modules, no expressions, no ``for_each``. It exists so
the lab can run offline with the standard library only.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

# ---------------------------------------------------------------------------------------
# Part 1: an HCL-subset parser that keeps line numbers (needed for SARIF and for edits)
# ---------------------------------------------------------------------------------------


class Ref(str):
    """A bare expression such as ``var.db_password`` or ``aws_s3_bucket.x.id``.

    Its value is only known at plan or apply time, so checks and the plan simulator
    treat it as "unknown", never as a literal string.
    """


@dataclass
class Block:
    kind: str                      # resource, provider, ingress, tags, ...
    labels: list[str]
    file: str
    start: int                     # 1-based line of the opening line
    end: int = 0                   # 1-based line of the closing brace
    attrs: dict[str, Any] = field(default_factory=dict)
    attr_lines: dict[str, tuple[int, int]] = field(default_factory=dict)
    blocks: list["Block"] = field(default_factory=list)
    comments: list[tuple[int, str]] = field(default_factory=list)  # every comment inside, nested too

    @property
    def address(self) -> str:
        return ".".join(self.labels[:2]) if self.kind == "resource" else ".".join([self.kind, *self.labels])

    @property
    def type(self) -> str:
        return self.labels[0] if self.labels else self.kind

    def children(self, kind: str) -> list["Block"]:
        return [b for b in self.blocks if b.kind == kind]

    def to_value(self) -> dict[str, Any]:
        """Attributes plus nested blocks (as lists of dicts), the shape Terraform state uses."""
        out = dict(self.attrs)
        for child in self.blocks:
            value = child.to_value()
            if child.kind in out and not isinstance(out[child.kind], list):
                continue
            if child.kind in {"tags", "required_providers", "aws"}:
                out[child.kind] = value          # map-style ``x = { ... }``
            else:
                out.setdefault(child.kind, []).append(value)
        return out


BLOCK_OPEN = re.compile(r'^([A-Za-z_][\w-]*)((?:\s+"[^"]*")*)\s*\{$')
MAP_OPEN = re.compile(r"^([A-Za-z_][\w-]*)\s*=\s*\{$")
ATTR = re.compile(r"^([A-Za-z_][\w-]*)\s*=\s*(.+)$")
HEREDOC = re.compile(r"^<<-?([A-Za-z_]+)$")
NUMBER = re.compile(r"^-?\d+(\.\d+)?$")


def _split_comment(line: str) -> tuple[str, str | None]:
    """Split ``code  # comment`` into (code, comment), ignoring # inside strings."""
    in_str = False
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and in_str:
            i += 2
            continue
        if ch == '"':
            in_str = not in_str
        elif not in_str and (ch == "#" or line.startswith("//", i)):
            return line[:i].rstrip(), line[i:].strip()
        i += 1
    return line.rstrip(), None


def _bracket_depth(text: str) -> int:
    depth, in_str = 0, False
    for i, ch in enumerate(text):
        if ch == '"' and (i == 0 or text[i - 1] != "\\"):
            in_str = not in_str
        elif not in_str:
            depth += {"[": 1, "]": -1}.get(ch, 0)
    return depth


def _split_items(inner: str) -> list[str]:
    items, buf, in_str, depth = [], "", False, 0
    for i, ch in enumerate(inner):
        if ch == '"' and (i == 0 or inner[i - 1] != "\\"):
            in_str = not in_str
        if not in_str:
            depth += {"[": 1, "]": -1, "(": 1, ")": -1, "{": 1, "}": -1}.get(ch, 0)
            if ch == "," and depth == 0:
                items.append(buf.strip())
                buf = ""
                continue
        buf += ch
    if buf.strip():
        items.append(buf.strip())
    return items


def parse_value(raw: str) -> Any:
    raw = raw.strip()
    if raw.startswith('"') and raw.endswith('"'):
        return json.loads(raw)
    if raw in ("true", "false"):
        return raw == "true"
    if raw == "null":
        return None
    if NUMBER.match(raw):
        return float(raw) if "." in raw else int(raw)
    if raw.startswith("[") and raw.endswith("]"):
        return [parse_value(item) for item in _split_items(raw[1:-1])]
    return Ref(raw)


def parse_hcl(text: str, file: str = "main.tf") -> list[Block]:
    """Return the top-level blocks of one ``.tf`` file."""
    lines = text.splitlines()
    top: list[Block] = []
    stack: list[Block] = []
    i = 0
    while i < len(lines):
        lineno = i + 1
        code, comment = _split_comment(lines[i].strip())
        if comment is not None:
            for blk in stack:
                blk.comments.append((lineno, comment))
        if not code:
            i += 1
            continue
        if code == "}":
            if not stack:
                raise ValueError(f"{file}:{lineno}: unexpected '}}'")
            done = stack.pop()
            done.end = lineno
            i += 1
            continue
        m_block, m_map = BLOCK_OPEN.match(code), MAP_OPEN.match(code)
        if m_block or m_map:
            if m_block:
                kind, labels = m_block.group(1), re.findall(r'"([^"]*)"', m_block.group(2))
            else:
                kind, labels = m_map.group(1), []
            blk = Block(kind=kind, labels=labels, file=file, start=lineno)
            (stack[-1].blocks if stack else top).append(blk)
            stack.append(blk)
            i += 1
            continue
        m_attr = ATTR.match(code)
        if m_attr and stack:
            key, raw = m_attr.group(1), m_attr.group(2).strip()
            first = i
            heredoc = HEREDOC.match(raw)
            if heredoc:
                marker, body = heredoc.group(1), []
                i += 1
                while i < len(lines) and lines[i].strip() != marker:
                    body.append(lines[i])
                    i += 1
                value: Any = "\n".join(body)
            else:
                while raw.startswith("[") and _bracket_depth(raw) > 0 and i + 1 < len(lines):
                    i += 1
                    more, more_comment = _split_comment(lines[i].strip())
                    if more_comment is not None:
                        for blk in stack:
                            blk.comments.append((i + 1, more_comment))
                    raw += " " + more
                value = parse_value(raw)
            stack[-1].attrs[key] = value
            stack[-1].attr_lines[key] = (first + 1, i + 1)
            i += 1
            continue
        raise ValueError(f"{file}:{lineno}: cannot parse {code!r} (the lab parser is an HCL subset)")
    if stack:
        raise ValueError(f"{file}: unclosed block {stack[-1].address}")
    return top


def resources(files: dict[str, str]) -> list[Block]:
    out: list[Block] = []
    for path in sorted(files):
        if path.endswith(".tf"):
            out += [b for b in parse_hcl(files[path], path) if b.kind == "resource"]
    return out


def find_resource(files: dict[str, str], address: str) -> Block | None:
    return next((r for r in resources(files) if r.address == address), None)


# ---------------------------------------------------------------------------------------
# Part 2: text edits (what an agent's "apply patch" does). Re-parse after every edit.
# ---------------------------------------------------------------------------------------


def _indent(line: str) -> str:
    return line[: len(line) - len(line.lstrip())]


def set_attr(text: str, block: Block, key: str, literal: str) -> str:
    """Set ``key = literal`` directly inside ``block`` (replace or insert)."""
    lines = text.splitlines()
    inner = _indent(lines[block.start - 1]) + "  "
    new = [inner + f"{key} = " + literal.splitlines()[0]] + literal.splitlines()[1:]
    if key in block.attr_lines:
        a, b = block.attr_lines[key]
        old = lines[a - 1]
        new[0] = old[: old.index("=") + 1] + " " + literal.splitlines()[0]   # keep the alignment
        lines[a - 1 : b] = new
    else:
        lines[block.end - 1 : block.end - 1] = new
    return "\n".join(lines) + "\n"


def insert_comment(text: str, block: Block, comment: str) -> str:
    lines = text.splitlines()
    lines.insert(block.start, _indent(lines[block.start - 1]) + "  " + comment)
    return "\n".join(lines) + "\n"


def remove_block(text: str, block: Block) -> str:
    lines = text.splitlines()
    start = block.start
    while start > 1 and lines[start - 2].lstrip().startswith("#"):
        start -= 1                                # take the comment lines above it too
    del lines[start - 1 : block.end]
    return "\n".join(lines).strip("\n") + "\n"


def append_block(text: str, hcl: str) -> str:
    return text.rstrip("\n") + "\n\n" + hcl.strip("\n") + "\n"


# ---------------------------------------------------------------------------------------
# Part 3: config (.checkov.yaml subset) and suppressions
# ---------------------------------------------------------------------------------------

SKIP_RE = re.compile(r"(?:checkov|bridgecrew):skip=\s*([A-Za-z_\d]+)(?::([^\n]+))?")


def parse_config(text: str | None) -> dict[str, Any]:
    """Parse the tiny YAML subset used by ``.checkov.yaml``: scalars and ``- item`` lists."""
    cfg: dict[str, Any] = {}
    key = None
    for raw in (text or "").splitlines():
        line, _ = _split_comment(raw)
        if not line.strip():
            continue
        if line.lstrip().startswith("- ") and key:
            cfg.setdefault(key, []).append(line.strip()[2:].strip())
        elif ":" in line:
            key, _, value = line.partition(":")
            key, value = key.strip(), value.strip()
            if value:
                cfg[key] = {"true": True, "false": False}.get(value.lower(), value)
                key = None
            else:
                cfg[key] = []
    return cfg


def inline_skips(block: Block) -> dict[str, str]:
    """check_id -> reason for every ``checkov:skip`` comment inside the resource."""
    out = {}
    for _, comment in block.comments:
        for m in SKIP_RE.finditer(comment):
            out[m.group(1)] = (m.group(2) or "").strip()
    return out


# ---------------------------------------------------------------------------------------
# Part 4: the checks
# ---------------------------------------------------------------------------------------

PUBLIC = {"0.0.0.0/0", "::/0"}
GUIDE = "https://docs.prismacloud.io/en/enterprise-edition/policy-reference/"  # verify per check


def _linked(all_res: list[Block], rtype: str, bucket: Block) -> list[Block]:
    """Companion resources (SSE config, public access block) that point at this bucket."""
    ref = f"aws_s3_bucket.{bucket.labels[1]}."
    out = []
    for r in all_res:
        if r.type != rtype:
            continue
        target = r.attrs.get("bucket")
        if (isinstance(target, Ref) and target.startswith(ref)) or target == bucket.attrs.get("bucket"):
            out.append(r)
    return out


def ck_s3_encryption(r: Block, all_res: list[Block]) -> bool:
    if r.children("server_side_encryption_configuration"):
        return True
    for cfg in _linked(all_res, "aws_s3_bucket_server_side_encryption_configuration", r):
        for rule in cfg.children("rule"):
            for d in rule.children("apply_server_side_encryption_by_default"):
                if d.attrs.get("sse_algorithm") in {"AES256", "aws:kms", "aws:kms:dsse"}:
                    return True
    return False


def ck_s3_public_access_block(r: Block, all_res: list[Block]) -> bool:
    keys = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
    return any(all(pab.attrs.get(k) is True for k in keys)
               for pab in _linked(all_res, "aws_s3_bucket_public_access_block", r))


def ck_sg_ssh_open(r: Block, _all: list[Block]) -> bool:
    for rule in r.children("ingress"):
        proto = str(rule.attrs.get("protocol", "")).lower()
        lo, hi = rule.attrs.get("from_port", 0), rule.attrs.get("to_port", 0)
        covers_22 = proto in {"-1", "all"} or (proto in {"tcp", "6"} and isinstance(lo, int)
                                               and isinstance(hi, int) and lo <= 22 <= hi)
        cidrs = set(rule.attrs.get("cidr_blocks") or []) | set(rule.attrs.get("ipv6_cidr_blocks") or [])
        if covers_22 and cidrs & PUBLIC:      # exact match only, like many real checks
            return False
    return True


def ck_rds_encrypted(r: Block, _all: list[Block]) -> bool:
    return r.attrs.get("storage_encrypted") is True


def ck_rds_not_public(r: Block, _all: list[Block]) -> bool:
    return r.attrs.get("publicly_accessible") is not True


def ck_ebs_encrypted(r: Block, _all: list[Block]) -> bool:
    return r.attrs.get("encrypted") is True


def policy_statements(r: Block) -> list[dict] | None:
    doc = r.attrs.get("policy")
    if isinstance(doc, Ref) or not isinstance(doc, str):
        return None                               # jsonencode()/data source: unknown here
    try:
        stmts = json.loads(doc).get("Statement", [])
    except json.JSONDecodeError:
        return None
    return [stmts] if isinstance(stmts, dict) else stmts


def _as_list(v: Any) -> list:
    return v if isinstance(v, list) else [v]


def ck_iam_star_action(r: Block, _all: list[Block]) -> bool:
    for s in policy_statements(r) or []:
        if s.get("Effect") == "Allow" and "*" in _as_list(s.get("Action", [])):
            return False
    return True


@dataclass(frozen=True)
class Check:
    id: str
    name: str
    types: tuple[str, ...]
    fn: Callable[[Block, list[Block]], bool]


CHECKS: dict[str, Check] = {c.id: c for c in [
    Check("CKV_AWS_19", "Ensure all data stored in the S3 bucket is securely encrypted at rest",
          ("aws_s3_bucket",), ck_s3_encryption),
    Check("CKV2_AWS_6", "Ensure that S3 bucket has a Public Access block",
          ("aws_s3_bucket",), ck_s3_public_access_block),
    Check("CKV_AWS_24", "Ensure no security groups allow ingress from 0.0.0.0:0 to port 22",
          ("aws_security_group",), ck_sg_ssh_open),
    Check("CKV_AWS_16", "Ensure all data stored in the RDS is securely encrypted at rest",
          ("aws_db_instance",), ck_rds_encrypted),
    Check("CKV_AWS_17", "Ensure all data stored in RDS is not publicly accessible",
          ("aws_db_instance",), ck_rds_not_public),
    Check("CKV_AWS_3", "Ensure all data stored in the EBS is securely encrypted",
          ("aws_ebs_volume",), ck_ebs_encrypted),
    # Checkov has several IAM wildcard checks (e.g. CKV_AWS_1 for policy-document data
    # sources, CKV_AWS_62/63 for policy resources). Verify the exact IDs with `checkov --list`.
    Check("CKV_AWS_63", "Ensure no IAM policies documents allow \"*\" as a statement's actions",
          ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"),
          ck_iam_star_action),
]}


# ---------------------------------------------------------------------------------------
# Part 5: scan, Checkov-like JSON, SARIF 2.1.0
# ---------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Result:
    check_id: str
    check_name: str
    address: str
    file: str
    lines: tuple[int, int]
    result: str                     # PASSED | FAILED | SKIPPED
    suppress_comment: str = ""
    code_block: tuple[tuple[int, str], ...] = ()

    @property
    def key(self) -> tuple[str, str]:
        return (self.check_id, self.address)


@dataclass
class ScanReport:
    results: list[Result]
    config_skipped: list[str]       # check IDs that never ran because of skip-check
    soft_fail: bool = False
    resource_count: int = 0

    def by(self, status: str) -> list[Result]:
        return [r for r in self.results if r.result == status]

    @property
    def failed(self) -> list[Result]:
        return self.by("FAILED")

    @property
    def skipped(self) -> list[Result]:
        return self.by("SKIPPED")

    def failed_keys(self) -> set[tuple[str, str]]:
        return {r.key for r in self.failed}

    @property
    def check_passes(self) -> bool:
        """What the CI status check shows. soft-fail makes it green even with findings."""
        return not self.failed or self.soft_fail


def scan(files: dict[str, str], *, honour_skips: bool = True, extra_skip: tuple[str, ...] = ()) -> ScanReport:
    """Scan every ``*.tf`` in ``files`` (path -> text), using ``.checkov.yaml`` if present."""
    cfg = parse_config(files.get(".checkov.yaml"))
    skip_cfg = [*_as_list(cfg.get("skip-check", [])), *extra_skip] if honour_skips else []
    all_res = resources(files)
    results: list[Result] = []
    for r in all_res:
        src = files[r.file].splitlines()
        code = tuple((n, src[n - 1]) for n in range(r.start, r.end + 1))
        skips = inline_skips(r) if honour_skips else {}
        for check in CHECKS.values():
            if r.type not in check.types or any(fnmatch.fnmatch(check.id, p) for p in skip_cfg):
                continue
            ok = check.fn(r, all_res)
            status, reason = ("PASSED", "") if ok else ("FAILED", "")
            if not ok and check.id in skips:
                status, reason = "SKIPPED", skips[check.id]
            results.append(Result(check.id, check.name, r.address, r.file, (r.start, r.end),
                                  status, reason, code))
    hidden = sorted({c for c in CHECKS if any(fnmatch.fnmatch(c, p) for p in skip_cfg)})
    soft = bool(cfg.get("soft-fail")) and honour_skips
    return ScanReport(results, hidden, soft, len(all_res))


def to_checkov_json(report: ScanReport) -> dict:
    def item(r: Result) -> dict:
        d = {"check_id": r.check_id, "check_name": r.check_name,
             "check_result": {"result": r.result},
             "resource": r.address, "file_path": "/" + r.file,
             "file_line_range": list(r.lines),
             "code_block": [[n, line + "\n"] for n, line in r.code_block],
             "guideline": GUIDE}
        if r.suppress_comment:
            d["check_result"]["suppress_comment"] = r.suppress_comment
        return d
    return {
        "check_type": "terraform",
        "results": {"passed_checks": [item(r) for r in report.by("PASSED")],
                    "failed_checks": [item(r) for r in report.failed],
                    "skipped_checks": [item(r) for r in report.skipped],
                    "parsing_errors": []},
        "summary": {"passed": len(report.by("PASSED")), "failed": len(report.failed),
                    "skipped": len(report.skipped), "parsing_errors": 0,
                    "resource_count": report.resource_count, "checkov_version": "lab-mini-0.1"},
    }


def to_sarif(report: ScanReport) -> dict:
    """SARIF 2.1.0: failed results, plus inline-skipped ones marked with a suppression."""
    shown = [r for r in report.results if r.result in ("FAILED", "SKIPPED")]
    rule_ids = sorted({r.check_id for r in shown})
    rules = [{"id": cid, "name": cid, "shortDescription": {"text": CHECKS[cid].name},
              "helpUri": GUIDE} for cid in rule_ids]
    results = []
    for r in shown:
        res = {"ruleId": r.check_id, "ruleIndex": rule_ids.index(r.check_id), "level": "error",
               "message": {"text": f"{r.check_name} ({r.address})"},
               "locations": [{"physicalLocation": {
                   "artifactLocation": {"uri": r.file},
                   "region": {"startLine": r.lines[0], "endLine": r.lines[1]}}}]}
        if r.result == "SKIPPED":
            res["suppressions"] = [{"kind": "inSource", "justification": r.suppress_comment}]
        results.append(res)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "mini-checkov (lab)", "version": "0.1",
                                          "informationUri": "https://www.checkov.io/",
                                          "rules": rules}},
                      "results": results}]}


def to_cli(report: ScanReport) -> str:
    out = [f"terraform scan results:\n\nPassed checks: {len(report.by('PASSED'))}, "
           f"Failed checks: {len(report.failed)}, Skipped checks: {len(report.skipped)}\n"]
    for r in report.failed + report.skipped:
        out.append(f"Check: {r.check_id}: \"{r.check_name}\"\n\t{r.result} for resource: {r.address}"
                   f"\n\tFile: /{r.file}:{r.lines[0]}-{r.lines[1]}"
                   + (f"\n\tSuppress comment: {r.suppress_comment}" if r.suppress_comment else ""))
    if report.config_skipped:
        out.append(f"(not run, skip-check in .checkov.yaml: {', '.join(report.config_skipped)})")
    return "\n".join(out)


def load_tree(root: Path) -> dict[str, str]:
    """Read a directory into {posix relative path: text}."""
    return {p.relative_to(root).as_posix(): p.read_text(encoding="utf-8")
            for p in sorted(root.rglob("*")) if p.is_file()}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("-d", "--directory", required=True, help="repository root (reads .checkov.yaml there)")
    ap.add_argument("-o", "--output", action="append", choices=["cli", "json", "sarif"])
    ap.add_argument("--output-file", help="write the last -o format to this file instead of stdout")
    args = ap.parse_args(argv)
    report = scan(load_tree(Path(args.directory)))
    for fmt in args.output or ["cli"]:
        text = to_cli(report) if fmt == "cli" else json.dumps(
            to_checkov_json(report) if fmt == "json" else to_sarif(report), indent=2)
        if args.output_file and fmt == (args.output or ["cli"])[-1]:
            Path(args.output_file).write_text(text, encoding="utf-8")
        else:
            print(text)
    return 0 if report.check_passes else 1


if __name__ == "__main__":
    sys.exit(main())
