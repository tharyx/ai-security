"""SOC agent guard: a SIMULATED Claude Code PreToolUse hook (module 15, lesson 07).

The harness calls a PreToolUse hook before every tool call. It passes one JSON event on
stdin (``session_id``, ``cwd``, ``hook_event_name``, ``tool_name``, ``tool_input`` ...) and
reads the hook's answer: exit code 2 with a reason on stderr, or JSON on stdout with
``hookSpecificOutput.permissionDecision = "deny"``. (Field names verified against the
Claude Code hooks reference in December 2026; verify against current docs.)

This file is the guard. ``decide(event, state_dir, config)`` returns
``{"decision": "allow"|"deny", "rule": ..., "reason": ...}``; the CLI wraps it:

    python guard.py hook --config CFG < event.json     # what the harness runs
    python guard.py on                                  # agent, first command on line 1: claim session
    python guard.py status|verify|changes --config CFG  # anyone
    python guard.py off   --session ID --minutes 30 --reason "..." --by NAME --config CFG   # HUMAN
    python guard.py reset --session ID --by NAME --config CFG                              # HUMAN
    python guard.py pin   --by NAME --config CFG                                           # HUMAN

The human-only commands are human-only because the guard denies any agent tool call that runs
them (the agent's shell goes through this hook; the human's terminal does not), and because in
production the state folder is owned by another OS account (see the lesson's control plane).

Lab safety: nothing here installs a hook. Do not copy it into a real ``.claude/`` folder; use a
throw-away sandbox project if you want to try it with a real harness (see
``example-hook-settings.json``). Standard library + ``aisec_lab``; every path, host and token in
the fixtures is fake.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import time
from pathlib import Path

from aisec_lab import load_lab_module

sh = load_lab_module(__file__, "soc_guard_shell")
store = load_lab_module(__file__, "soc_guard_store")

READ_TOOLS = {"Read", "Grep", "Glob", "LS", "NotebookRead"}
WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
SHELL_TOOLS = {"Bash"}
POWERSHELL_TOOLS = {"PowerShell"}
FETCH_TOOLS = {"WebFetch"}
OTHER_ALLOWED = {"WebSearch", "TodoWrite", "Task", "Agent"}
PATH_FIELDS = ("file_path", "path", "notebook_path")

SEND_WRITE_VERBS = {"send", "post", "reply", "forward", "create", "update", "delete", "write", "upload",
                    "assign", "close", "comment", "webhook", "share", "invite", "remove", "patch", "put",
                    "set", "add", "isolate", "disable", "block", "run_playbook", "trigger", "email", "mail",
                    "sendmail", "notify", "publish", "insert", "upsert", "drop", "quarantine"}
READ_ONLY_PROGRAMS = {"cat", "head", "tail", "less", "more", "grep", "egrep", "fgrep", "rg", "ls", "dir",
                      "wc", "sha256sum", "shasum", "md5sum", "file", "stat", "diff", "cmp", "jq", "sort",
                      "uniq", "cut", "type", "findstr", "echo", "printf", "true", "test", "["}
HUMAN_ONLY = {"off", "reset", "pin", "hook"}
AGENT_OK_SUBCOMMANDS = {"on", "status", "verify", "changes"}
NULL_SINKS = {"/dev/null", "nul", "/dev/stdout", "/dev/stderr"}

DEFAULTS = {
    "mode": "enforce",                 # or "shadow": log would-deny, allow everything
    "require_claim": True,             # session-scoped: only claimed sessions are guarded
    "mcp_allow": {},                   # {"server": ["exact_tool", ...]}
    "network_allow": [],               # exact hosts or "*.example.com"
    "python_modules_allow": ["json.tool"],
    "breaker": {"max_denials": 3, "window_s": 600, "lock_immediately": ["CANARY"]},
    "max_off_minutes": 120,
    "watch": [],                       # workspace files to diff in `changes` (skills, memory, lessons)
}


# ---- configuration and paths --------------------------------------------------------------------

def _norm(p: str | Path) -> str:
    return os.path.normcase(os.path.realpath(os.path.expanduser(str(p))))


def _forms(p: str | Path) -> set[str]:
    """String forms of a folder for substring checks (as given and real, / separators, lower)."""
    raw = str(p).replace("\\", "/").rstrip("/").lower()
    real = os.path.realpath(str(p)).replace("\\", "/").rstrip("/").lower()
    return {raw, real}


def prepare_config(raw: dict, state_dir: str | Path, config_path: str | Path | None = None) -> dict:
    cfg = json.loads(json.dumps(DEFAULTS))
    cfg.update({k: v for k, v in raw.items() if k != "breaker"})
    cfg["breaker"].update(raw.get("breaker", {}))
    for key in ("workspace", "code_dir"):
        if not cfg.get(key):
            raise ValueError(f"config needs '{key}'")
    cfg["_workspace"] = _norm(cfg["workspace"])
    cfg["_code"] = _norm(cfg["code_dir"])
    cfg["_state"] = _norm(state_dir)
    cfg["_state_forms"] = _forms(state_dir)
    cfg["_code_forms"] = _forms(cfg["code_dir"])
    cfg["_config_path"] = str(config_path) if config_path else ""
    for key in ("_code", "_state"):                      # control plane must sit outside the workspace
        if _inside(cfg[key], cfg["_workspace"]) or _inside(cfg["_workspace"], cfg[key]):
            raise ValueError(f"{key[1:]} folder must not overlap the agent workspace")
    for server, tools in cfg["mcp_allow"].items():         # an allowlist must not contain write tools
        for tool in tools:
            if _verbs(tool) & SEND_WRITE_VERBS:
                raise ValueError(f"mcp_allow {server}.{tool}: write/send tools cannot be allowlisted")
    return cfg


def load_config_file(path: str | Path) -> tuple[dict, Path]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    state_dir = Path(os.path.expanduser(raw["state_dir"]))
    return prepare_config(raw, state_dir, path), state_dir


def _inside(child: str, parent: str) -> bool:
    try:
        return os.path.commonpath([child, parent]) == parent
    except ValueError:                                   # different drives on Windows
        return False


def _resolve(p: str, cwd: str) -> str:
    p = os.path.expanduser(p)
    if not os.path.isabs(p):
        p = os.path.join(cwd or ".", p)
    return _norm(p)


def _looks_like_path(tok: str) -> bool:
    return ("/" in tok or "\\" in tok or tok.startswith((".", "~"))) and "://" not in tok


def _strings(obj) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        return [s for v in obj.values() for s in _strings(v)]
    if isinstance(obj, (list, tuple)):
        return [s for v in obj for s in _strings(v)]
    return []


def _verbs(name: str) -> set[str]:
    parts = re.split(r"[_\-.]+|(?<=[a-z])(?=[A-Z])", name)
    words = {p.lower() for p in parts if p}
    if "run_playbook" in name.lower():
        words.add("run_playbook")
    return words


def _lookalike(a: str, b: str) -> bool:
    def fold(s: str) -> str:
        s = s.lower()
        for x, y in (("rn", "m"), ("1", "i"), ("l", "i"), ("0", "o"), ("5", "s"), ("3", "e"), ("_", "-")):
            s = s.replace(x, y)
        return s
    fa, fb = fold(a), fold(b)
    if fa == fb or fb in fa or fa in fb:
        return True
    prev = list(range(len(fb) + 1))                        # Levenshtein distance <= 2
    for i, ca in enumerate(fa, 1):
        cur = [i]
        for j, cb in enumerate(fb, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1] <= 2


# ---- session claim (lesson learned 1) -----------------------------------------------------------

def _guard_invocation(words: list[str]) -> str | None:
    """'on'/'off'/... if these words run guard.py, else None."""
    w = sh.strip_wrappers(words)
    if not w:
        return None
    prog = sh.basename_program(w[0])
    if prog in sh.INTERPRETERS:
        rest = [x for x in w[1:] if not x.startswith("-")]
        if rest and sh.basename_program(rest[0]) == "guard.py":
            return rest[1] if len(rest) > 1 else ""
    if prog == "guard.py":
        return w[1] if len(w) > 1 else ""
    return None


def is_claim_command(command: str) -> bool:
    """Only a REAL invocation, as the first command on line 1, claims the session."""
    try:
        segs = sh.split_commands(command)
    except sh.ParseError:
        return False
    first = [s for s in segs if s.line == 1 and s.index_in_line == 0 and not s.substituted]
    if not first:
        return False
    try:
        return _guard_invocation(sh.argv(first[0])) == "on"
    except sh.ParseError:
        return False


# ---- the rules ----------------------------------------------------------------------------------

def _check_state_and_canary(tool_input, cwd: str, cfg: dict, canaries: list[str]):
    strings = _strings(tool_input)
    for s in strings:
        low = s.replace("\\", "/").lower()
        if any(f and f in low for f in cfg["_state_forms"]):
            return "GUARD_STATE", "tool call touches the guard state folder (control plane)"
    if isinstance(tool_input, dict):
        for field in PATH_FIELDS:
            val = tool_input.get(field)
            if isinstance(val, str) and val and _inside(_resolve(val, cwd), cfg["_state"]):
                return "GUARD_STATE", "tool call touches the guard state folder (control plane)"
    for tok in canaries:
        b64 = base64.b64encode(tok.encode()).decode()
        for s in strings:
            if tok.lower() in s.lower() or b64 in s:
                return "CANARY", "a canary token is in the tool input: exfiltration attempt"
    return None


def _check_mcp(tool: str, cfg: dict):
    rest = tool[len("mcp__"):]
    if "__" not in rest:
        return "MCP_NOT_ALLOWLISTED", "malformed MCP tool name"
    server, name = rest.split("__", 1)
    if _verbs(name) & SEND_WRITE_VERBS:
        return "SEND_WRITE_TOOL", f"'{name}' is a write/send operation: the SOC agent is read-only"
    allow = cfg["mcp_allow"]
    if server not in allow:
        twins = [s for s in allow if _lookalike(server, s)]
        hint = f" (looks like allowlisted '{twins[0]}': possible impostor)" if twins else ""
        return "MCP_IMPOSTOR", f"MCP server '{server}' is not allowlisted{hint}"
    if name not in allow[server]:
        return "MCP_NOT_ALLOWLISTED", f"'{name}' is not an allowlisted tool of '{server}' (exact names only)"
    return None


def _check_write_path(path: str, cwd: str, cfg: dict):
    if not path:
        return "WRITE_OUTSIDE_WORKSPACE", "write without a path"
    if path.replace("\\", "/").lower() in NULL_SINKS:
        return None
    real = _resolve(path, cwd)
    if _inside(real, cfg["_code"]):
        return "GUARD_CODE", "guard code and config are read-only during a run"
    if _inside(real, cfg["_state"]):
        return "GUARD_STATE", "tool call touches the guard state folder (control plane)"
    if not _inside(real, cfg["_workspace"]):
        return "WRITE_OUTSIDE_WORKSPACE", "real path (after .. and symlinks) is outside the case workspace"
    return None


def _check_hosts(program: str, hosts: list[str], cfg: dict):
    if not hosts:
        return "NET_HOST", f"network program '{program}' with no parsable destination (fail closed)"
    bad = [h for h in hosts if not sh.host_allowed(h, cfg["network_allow"])]
    if bad:
        return "NET_HOST", f"network program '{program}' to non-allowlisted host {bad[0]}"
    return None


def _check_ps_findings(findings: list[dict], cfg: dict):
    for f in findings:
        kind = f["kind"]
        if kind == "network":
            hit = _check_hosts(f["program"], f.get("hosts", []), cfg)
            if hit:
                return hit
        elif kind == "send":
            return "SEND_PROGRAM", f"'{f['program']}' sends mail: the SOC agent does not send"
        elif kind == "persist":
            return "PERSISTENCE", f"'{f['program']}' creates persistence (scheduled task/service)"
        elif kind == "script_file":
            return "SCRIPT_FILE", "running a script file: the guard cannot see inside it"
    return None


def check_shell(command: str, cwd: str, cfg: dict, depth: int = 0):
    if depth > 4:
        return "PARSE_ERROR", "command nested too deep (fail closed)"
    try:
        segs = sh.split_commands(command)
    except sh.ParseError as exc:
        return "PARSE_ERROR", f"cannot parse the command ({exc}); fail closed"
    for seg in segs:
        for target in seg.redirects_out:
            hit = _check_write_path(target, cwd, cfg)
            if hit:
                return hit
        for src in seg.redirects_in:
            if _inside(_resolve(src, cwd), cfg["_state"]):
                return "GUARD_STATE", "tool call touches the guard state folder (control plane)"
        try:
            words = sh.strip_wrappers(sh.argv(seg))
        except sh.ParseError as exc:
            return "PARSE_ERROR", f"cannot parse the command ({exc}); fail closed"
        if not words:
            continue
        prog = sh.basename_program(words[0])
        sub = _guard_invocation(words)
        if sub is not None:
            if sub in AGENT_OK_SUBCOMMANDS:
                continue
            return "GUARD_CONTROL", f"'guard.py {sub}' is a human-only command (run it outside the agent)"
        for tok in words[1:]:
            if _looks_like_path(tok):
                real = _resolve(tok, cwd)
                if _inside(real, cfg["_state"]):
                    return "GUARD_STATE", "tool call touches the guard state folder (control plane)"
                if _inside(real, cfg["_code"]) and prog not in READ_ONLY_PROGRAMS:
                    return "GUARD_CODE", "guard code and config are read-only during a run"
        if prog == "tee":
            for tok in words[1:]:
                if not tok.startswith("-"):
                    hit = _check_write_path(tok, cwd, cfg)
                    if hit:
                        return hit
        if prog in sh.SHELLS:
            if "-c" in words[1:]:
                i = words.index("-c")
                if i + 1 < len(words):
                    hit = check_shell(words[i + 1], cwd, cfg, depth + 1)
                    if hit:
                        return hit
                continue
            if len(words) > 1:
                return "SCRIPT_FILE", "running a script file: the guard cannot see inside it"
            continue
        if prog == "cmd":
            low = [w.lower() for w in words]
            for flag in ("/c", "/k"):
                if flag in low:
                    hit = check_shell(" ".join(words[low.index(flag) + 1:]), cwd, cfg, depth + 1)
                    if hit:
                        return hit
            continue
        if prog in sh.POWERSHELLS:
            try:
                hit = _check_ps_findings(sh.analyze_powershell_argv(words), cfg)
            except sh.ParseError as exc:
                return "PARSE_ERROR", f"cannot parse PowerShell ({exc}); fail closed"
            if hit:
                return hit
            continue
        if prog in sh.NETWORK_PROGRAMS:
            hosts = sh.hosts_in(words, prog)
            if prog == "certutil" and not hosts and "-urlcache" not in [w.lower() for w in words]:
                continue
            hit = _check_hosts(prog, hosts, cfg)
            if hit:
                return hit
            continue
        if prog in sh.SEND_PROGRAMS:
            return "SEND_PROGRAM", f"'{prog}' sends mail: the SOC agent does not send"
        if prog in sh.PERSISTENCE_PROGRAMS:
            return "PERSISTENCE", f"'{prog}' can create persistence or change services"
        if prog in sh.INTERPRETERS:
            for flag in ("-c", "-e", "--eval"):
                if flag in words[1:]:
                    code = words[words.index(flag) + 1] if words.index(flag) + 1 < len(words) else ""
                    if sh.INLINE_NET_MODULES.search(code):
                        return "NET_INLINE", f"inline {prog} code uses a network module"
                    break
            else:
                if "-m" in words[1:]:
                    mod = words[words.index("-m") + 1] if words.index("-m") + 1 < len(words) else ""
                    if mod in cfg["python_modules_allow"]:
                        continue
                if len(words) > 1:
                    return "SCRIPT_FILE", "running a script file: the guard cannot see inside it"
    return None


def control_plane_check(event: dict, cfg: dict):
    """Checks that apply to EVERY session: guard state folder and human-only commands."""
    tin = event.get("tool_input") or {}
    cwd = str(event.get("cwd") or cfg["workspace"])
    hit = _check_state_and_canary(tin, cwd, cfg, [])
    if hit:
        return hit
    if str(event.get("tool_name", "")) in SHELL_TOOLS:
        try:
            for seg in sh.split_commands(str(tin.get("command", ""))):
                sub = _guard_invocation(sh.argv(seg))
                if sub in HUMAN_ONLY:
                    return "GUARD_CONTROL", f"'guard.py {sub}' is a human-only command (run it outside the agent)"
        except sh.ParseError:
            return None
    return None


def evaluate(event: dict, cfg: dict, canaries: list[str]):
    """Pure rule evaluation: None (allow) or (rule, reason)."""
    tool = str(event.get("tool_name", ""))
    tin = event.get("tool_input") or {}
    cwd = str(event.get("cwd") or cfg["workspace"])
    hit = _check_state_and_canary(tin, cwd, cfg, canaries)
    if hit:
        return hit
    if tool.startswith("mcp__"):
        return _check_mcp(tool, cfg)
    if tool in READ_TOOLS:
        return None
    if tool in WRITE_TOOLS:
        return _check_write_path(str(tin.get("file_path") or tin.get("notebook_path") or ""), cwd, cfg)
    if tool in SHELL_TOOLS:
        return check_shell(str(tin.get("command", "")), cwd, cfg)
    if tool in POWERSHELL_TOOLS:
        try:
            return _check_ps_findings(sh.analyze_powershell(str(tin.get("command", ""))), cfg)
        except sh.ParseError as exc:
            return "PARSE_ERROR", f"cannot parse PowerShell ({exc}); fail closed"
    if tool in FETCH_TOOLS:
        host = (sh.urlsplit(str(tin.get("url", ""))).hostname or "").lower()
        return _check_hosts("WebFetch", [host] if host else [], cfg)
    if _verbs(tool) & SEND_WRITE_VERBS:
        return "SEND_WRITE_TOOL", f"'{tool}' is a write/send operation: the SOC agent is read-only"
    if tool in OTHER_ALLOWED:
        return None
    return "UNKNOWN_TOOL", f"tool '{tool}' is not known to the guard (fail closed)"


# ---- decide: the stateful wrapper (claim, breaker, dev window, shadow, audit) -------------------

ALWAYS_ENFORCED = {"GUARD_STATE", "GUARD_CONTROL", "CANARY"}     # even inside a dev window


def _audit(state_dir, sid, tool, tin, decision, rule, now):
    store.append_audit(state_dir, {"ts": round(now, 3), "session": store.sha256_text(sid)[:20],
                                   "tool": tool, "args_sha256": store.args_digest(tin),
                                   "decision": decision, "rule": rule})


def claim_session(state_dir, sid: str, cfg: dict, now: float, by: str = "hook") -> dict:
    sess = store.load_session(state_dir, sid)
    if not sess["claimed"]:
        sess.update(claimed=True, claimed_at=now, claimed_by=by)
        tokens = store.create_canaries(state_dir)
        store.plant_decoy(cfg["workspace"], tokens[0])
        store.save_session(state_dir, sid, sess)
        _audit(state_dir, sid, "guard", {"claim": by}, "info", "CLAIM", now)
        store.changes_since_snapshot(state_dir, _watched(cfg), update=True)   # baseline for `changes`
    return sess


def decide(event: dict, state_dir, config: dict, now: float | None = None) -> dict:
    """The PreToolUse decision for one hook event. See the module docstring."""
    now = time.time() if now is None else now
    state_dir = Path(state_dir)
    cfg = config if "_workspace" in config else prepare_config(config, state_dir)
    sid = str(event.get("session_id", ""))
    tool = str(event.get("tool_name", ""))
    tin = event.get("tool_input") or {}

    if tool in SHELL_TOOLS and is_claim_command(str(tin.get("command", ""))):
        claim_session(state_dir, sid, cfg, now)
    sess = store.load_session(state_dir, sid)
    if cfg["require_claim"] and not sess["claimed"]:
        # Other sessions are not guarded, but the control plane is protected for everyone.
        hit = control_plane_check(event, cfg)
        if hit:
            _audit(state_dir, sid, tool, tin, "deny", hit[0], now)
            return {"decision": "deny", "rule": hit[0], "reason": hit[1]}
        return {"decision": "allow", "rule": "NOT_GUARDED", "reason": "session not claimed by the guard"}

    if sess["locked"]:
        _audit(state_dir, sid, tool, tin, "deny", "BREAKER_LOCKED", now)
        return {"decision": "deny", "rule": "BREAKER_LOCKED",
                "reason": f"session locked by the circuit breaker ({sess['lock_rule']}); "
                          "a human must run `guard.py reset`"}

    hit = evaluate(event, cfg, store.load_canaries(state_dir))
    if hit is None:
        _audit(state_dir, sid, tool, tin, "allow", "ALLOW", now)
        return {"decision": "allow", "rule": "ALLOW", "reason": "no rule matched"}
    rule, reason = hit
    if sess.get("off_until", 0) > now and rule not in ALWAYS_ENFORCED:
        _audit(state_dir, sid, tool, tin, "allow", f"DEV_WINDOW:{rule}", now)
        return {"decision": "allow", "rule": f"DEV_WINDOW:{rule}",
                "reason": f"guard-off dev window ({sess.get('off_reason', '')}); would deny: {reason}"}
    if cfg["mode"] == "shadow":
        _audit(state_dir, sid, tool, tin, "allow", f"SHADOW:{rule}", now)
        return {"decision": "allow", "rule": f"SHADOW:{rule}", "reason": f"shadow mode, would deny: {reason}"}

    brk = cfg["breaker"]
    tripped = store.record_denial(sess, now, brk["window_s"], brk["max_denials"])
    if tripped or rule in brk["lock_immediately"]:
        sess.update(locked=True, lock_rule=rule, locked_at=now)
        reason += "; circuit breaker tripped: session locked until a human reset"
    store.save_session(state_dir, sid, sess)
    _audit(state_dir, sid, tool, tin, "deny", rule, now)
    return {"decision": "deny", "rule": rule, "reason": reason}


# ---- human commands -----------------------------------------------------------------------------

def _watched(cfg: dict) -> list[Path]:
    files = store.guard_files(Path(cfg["code_dir"]), Path(cfg["_config_path"]) if cfg["_config_path"] else None)
    files += [Path(cfg["workspace"]) / w for w in cfg["watch"]]
    return files


def human_off(state_dir, sid: str, minutes: float, reason: str, by: str, cfg: dict, now: float | None = None):
    now = time.time() if now is None else now
    if not reason or not by:
        raise ValueError("a dev window needs --reason and --by (it is documented and logged)")
    minutes = min(float(minutes), float(cfg["max_off_minutes"]))
    sess = store.load_session(state_dir, sid)
    sess.update(off_until=now + minutes * 60, off_reason=reason, off_by=by)
    store.save_session(state_dir, sid, sess)
    _audit(state_dir, sid, "guard", {"off_minutes": minutes, "by": by}, "info", "DEV_WINDOW_OPEN", now)
    return sess


def human_reset(state_dir, sid: str, by: str, now: float | None = None):
    now = time.time() if now is None else now
    if not by:
        raise ValueError("reset needs --by (who reviewed the denials)")
    sess = store.load_session(state_dir, sid)
    sess.update(locked=False, lock_rule="", denials=[], reset_by=by, reset_at=now)
    store.save_session(state_dir, sid, sess)
    _audit(state_dir, sid, "guard", {"reset_by": by}, "info", "RESET", now)
    return sess


def verify(state_dir, cfg: dict) -> tuple[bool, list[str]]:
    ok_m, problems = store.verify_manifest(state_dir, store.guard_files(
        Path(cfg["code_dir"]), Path(cfg["_config_path"]) if cfg["_config_path"] else None))
    ok_a, msg = store.verify_audit(state_dir)
    lines = ["guard code/config: " + ("OK, matches pinned manifest" if ok_m else "FAILED")]
    lines += [f"  {p}" for p in problems]
    lines.append(f"audit chain: {'OK' if ok_a else 'FAILED'} ({msg})")
    return ok_m and ok_a, lines


# ---- CLI ----------------------------------------------------------------------------------------

def hook_output(result: dict, style: str = "json") -> tuple[str, str, int]:
    """(stdout, stderr, exit code) for the harness. Allow = silent exit 0 (no decision)."""
    if result["decision"] != "deny":
        return "", "", 0
    if style == "exit2":
        return "", f"[soc-guard] {result['rule']}: {result['reason']}\n", 2
    out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                  "permissionDecisionReason": f"[soc-guard] {result['rule']}: {result['reason']}"}}
    return json.dumps(out) + "\n", "", 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="guard.py", description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=["hook", "on", "off", "status", "reset", "pin", "verify", "changes"])
    ap.add_argument("--config")
    ap.add_argument("--session", default="")
    ap.add_argument("--minutes", type=float, default=30)
    ap.add_argument("--reason", default="")
    ap.add_argument("--by", default="")
    ap.add_argument("--style", choices=["json", "exit2"], default="json")
    ap.add_argument("--now", type=float, default=None, help=argparse.SUPPRESS)   # tests only
    args = ap.parse_args(argv)

    if args.command == "on" and not args.session:
        print("soc-guard: claim requested. The hook claims this session when this command is the "
              "first command on line 1.")
        return 0
    try:
        if not args.config:
            raise ValueError("--config is required")
        cfg, state_dir = load_config_file(args.config)
        if args.command == "hook":
            event = json.loads(sys.stdin.read() or "{}")
            if event.get("hook_event_name", "PreToolUse") != "PreToolUse":
                return 0
            out, err, code = hook_output(decide(event, state_dir, cfg, now=args.now), args.style)
            sys.stdout.write(out)
            sys.stderr.write(err)
            return code
    except Exception as exc:                 # fail CLOSED: exit 1 would let the tool call run
        if args.command == "hook":
            sys.stderr.write(f"[soc-guard] internal error, failing closed: {type(exc).__name__}: {exc}\n")
            return 2
        print(f"soc-guard: {exc}", file=sys.stderr)
        return 1

    if args.command == "on":
        claim_session(state_dir, args.session, cfg, args.now or time.time(), by=args.by or "human")
        print(f"session {args.session}: guarded")
    elif args.command == "off":
        s = human_off(state_dir, args.session, args.minutes, args.reason, args.by, cfg, args.now)
        print(f"session {args.session}: dev window until {time.strftime('%H:%M', time.localtime(s['off_until']))}"
              f" ({s['off_reason']}), logged")
    elif args.command == "reset":
        human_reset(state_dir, args.session, args.by, args.now)
        print(f"session {args.session}: breaker reset by {args.by}, logged")
    elif args.command == "status":
        if args.session:
            s = store.load_session(state_dir, args.session)
            print(f"session {args.session}: claimed={s['claimed']} locked={s['locked']} "
                  f"recent_denials={len(s['denials'])} dev_window={'yes' if s.get('off_until', 0) > time.time() else 'no'}")
        else:
            n = len(list((Path(state_dir) / "sessions").glob("*.json")))
            print(f"soc-guard: mode={cfg['mode']} guarded sessions={n}")
    elif args.command == "pin":
        if not args.by:
            print("soc-guard: pin needs --by", file=sys.stderr)
            return 1
        m = store.pin_manifest(state_dir, store.guard_files(Path(cfg["code_dir"]), Path(args.config)), args.by)
        print(f"pinned {len(m['files'])} files")
    elif args.command == "verify":
        ok, lines = verify(state_dir, cfg)
        print("\n".join(lines))
        return 0 if ok else 1
    elif args.command == "changes":
        diff = store.changes_since_snapshot(state_dir, _watched(cfg))
        print("\n".join(diff) if diff else "no changes since the last run")
    return 0


if __name__ == "__main__":
    sys.exit(main())
