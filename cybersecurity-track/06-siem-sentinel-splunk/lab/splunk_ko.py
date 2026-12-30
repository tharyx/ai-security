"""Splunk knowledge objects, simulated offline (lesson 07).

A tiny model of what Splunk does to an event at SEARCH TIME, in the documented order:

    1 field extraction (EXTRACT-, then REPORT- with DELIMS, then automatic key=value)
    2 field aliases      (FIELDALIAS-)
    3 calculated fields  (EVAL-)
    4 lookups            (LOOKUP-)
    5 event types        (eventtypes.conf)
    6 tags               (tags.conf)

Each step can only use fields made by the steps BEFORE it. That one rule explains most
"my calculated field is empty" and "my event type never matches" tickets. The module also
has a search-macro expander, a workflow-action renderer, a linter that spots the ordering
mistakes in a config (for example one written by an AI assistant), and a checker for the
CIM Authentication data model.

It is a teaching model, not Splunk: the config is Python dicts that LOOK like props.conf,
transforms.conf, eventtypes.conf, tags.conf and macros.conf, and the eval language is a
small subset. All data is FAKE (example.com / contoso.example names, RFC 5737 IPs).
Standard library only.

Run:  python cybersecurity-track/06-siem-sentinel-splunk/lab/splunk_ko.py
"""

import fnmatch
import re
from urllib.parse import quote

# ============================================================================ fake raw events
# Three products log the same thing (a login) with three different field names.
RAW_EVENTS = [
    {"_time": "2026-12-01T09:00:01Z", "host": "web01.example.com", "source": "/var/log/secure",
     "sourcetype": "fake:sshd",
     "_raw": "Dec 01 09:00:01 web01 sshd[2101]: Failed password for alice from 203.0.113.50 port 50122 ssh2"},
    {"_time": "2026-12-01T09:00:03Z", "host": "web01.example.com", "source": "/var/log/secure",
     "sourcetype": "fake:sshd",
     "_raw": "Dec 01 09:00:03 web01 sshd[2101]: Failed password for alice from 203.0.113.50 port 50124 ssh2"},
    {"_time": "2026-12-01T09:00:09Z", "host": "web01.example.com", "source": "/var/log/secure",
     "sourcetype": "fake:sshd",
     "_raw": "Dec 01 09:00:09 web01 sshd[2101]: Accepted password for alice from 203.0.113.50 port 50130 ssh2"},
    {"_time": "2026-12-01T09:00:05Z", "host": "vpn01.example.com", "source": "udp:514",
     "sourcetype": "fake:vpn",
     "_raw": "ts=2026-12-01T09:00:05Z vendor_action=deny login=ALICE client_ip=198.51.100.66 gw=vpn01.example.com"},
    {"_time": "2026-12-01T09:00:07Z", "host": "vpn01.example.com", "source": "udp:514",
     "sourcetype": "fake:vpn",
     "_raw": "ts=2026-12-01T09:00:07Z vendor_action=allow login=bob client_ip=198.51.100.67 gw=vpn01.example.com"},
    {"_time": "2026-12-01T09:01:00Z", "host": "portal.example.com", "source": "/data/portal_auth.csv",
     "sourcetype": "fake:portal",
     "_raw": "2026-12-01T09:01:00Z,203.0.113.77,bob,FAIL,portal"},
    {"_time": "2026-12-01T09:01:02Z", "host": "portal.example.com", "source": "/data/portal_auth.csv",
     "sourcetype": "fake:portal",
     "_raw": "2026-12-01T09:01:02Z,203.0.113.77,carol,FAIL,portal"},
]

# transforms.conf-style lookup definitions. CSV lookups match case-sensitively by default.
LOOKUPS = {
    "identities": {
        "rows": [
            {"user": "alice", "priority": "critical", "department": "finance"},
            {"user": "bob", "priority": "medium", "department": "it"},
            {"user": "carol", "priority": "low", "department": "hr"},
        ],
        "case_sensitive_match": True,
    },
}

# eventtypes.conf-style: a search string (field=value terms, AND) and a priority (1 = first).
EVENTTYPES = {
    "failed_login": {"search": "action=failure app=*", "priority": 1},
    "successful_login": {"search": "action=success app=*", "priority": 1},
    "vip_activity": {"search": "priority=critical", "priority": 2},
}

# tags.conf-style: field=value -> tags.
TAGS = {
    "eventtype=failed_login": ["authentication", "failure"],
    "eventtype=successful_login": ["authentication"],
    "eventtype=vip_activity": ["vip"],
}

# props.conf-style config per sourcetype: the FIXED (reviewed) version.
PROPS_FIXED = {
    "fake:sshd": {
        "KV_MODE": "none",
        "EXTRACT-a_ssh": r"(?P<ssh_status>Failed|Accepted) password for (?:invalid user )?(?P<ssh_user>\S+)"
                         r" from (?P<ssh_src>\S+)",
        "FIELDALIAS-cim": "ssh_user AS user ssh_src AS src host AS dest",
        "EVAL-action": 'case(ssh_status=="Failed","failure",ssh_status=="Accepted","success")',
        "EVAL-app": '"sshd"',
        "LOOKUP-id": "identities user OUTPUTNEW priority department",
    },
    "fake:vpn": {
        # KV_MODE defaults to auto: key=value pairs become fields
        "FIELDALIAS-cim": "login AS user client_ip AS src gw AS dest",
        "EVAL-user": "lower(user)",                      # uses the alias: aliases run before EVAL
        "EVAL-action": 'case(vendor_action=="deny","failure",vendor_action=="allow","success")',
        "EVAL-app": '"vpn"',
        "LOOKUP-id": "identities user OUTPUTNEW priority department",
    },
    "fake:portal": {
        "KV_MODE": "none",
        "REPORT-csv": {"DELIMS": ",", "FIELDS": ["ts", "src_addr", "account", "result", "app_name"]},
        "FIELDALIAS-cim": "src_addr AS src account AS user app_name AS app",
        "EVAL-action": 'case(result=="FAIL","failure",result=="OK","success")',
        "EVAL-dest": '"portal.example.com"',
        "LOOKUP-id": "identities user OUTPUTNEW priority department",
    },
}

# The NAIVE version: plausible at a glance (the kind of config a rushed human or an AI
# assistant writes), but every bug below is an ORDERING or CASE mistake.
PROPS_NAIVE = {
    "fake:sshd": {
        "KV_MODE": "none",
        "EXTRACT-a_ssh": r"(?P<ssh_status>Failed|Accepted) password for (?:invalid user )?(?P<ssh_user>\S+)"
                         r" from (?P<ssh_src>\S+)",
        "FIELDALIAS-cim": "ssh_user AS user ssh_src AS src host AS dest",
        "EVAL-action": 'case(ssh_status=="Failed","failure",ssh_status=="Accepted","success")',
        # BUG 1: same stanza, evaluated in parallel: `action` does not exist yet here
        "EVAL-is_failure": 'if(action=="failure","yes","no")',
        # BUG 2: `priority` comes from the lookup, which runs AFTER calculated fields
        "EVAL-priority_label": "upper(priority)",
        "EVAL-app": '"sshd"',
        "LOOKUP-id": "identities user OUTPUTNEW priority department",
    },
    "fake:vpn": {
        # BUG 3: no lower(): ALICE does not match "alice" in a case-sensitive lookup
        "FIELDALIAS-cim": "login AS user client_ip AS src gw AS dest",
        "EVAL-action": 'case(vendor_action=="deny","failure",vendor_action=="allow","success")',
        "EVAL-app": '"vpn"',
        "LOOKUP-id": "identities user OUTPUTNEW priority department",
    },
    "fake:portal": {
        "KV_MODE": "none",
        "REPORT-csv": {"DELIMS": ",", "FIELDS": ["ts", "src_addr", "account", "result", "app_name"]},
        # BUG 4: aliases the wrong source name (src_ip does not exist here): src stays empty
        # BUG 5: no EVAL-dest, so the CIM field dest is missing
        "FIELDALIAS-cim": "src_ip AS src account AS user app_name AS app",
        "EVAL-action": 'case(result=="FAIL","failure",result=="OK","success")',
        "LOOKUP-id": "identities user OUTPUTNEW priority department",
    },
}

# BUG 6 (naive event types): an event type that searches a TAG. Tags are applied after
# event types, so this event type can never match.
EVENTTYPES_NAIVE = dict(EVENTTYPES)
EVENTTYPES_NAIVE["vip_failure"] = {"search": "tag=failure priority=critical", "priority": 3}

ORDER = ["extract", "report", "kv", "fieldalias", "eval", "lookup", "eventtype", "tag"]


# ============================================================================ tiny eval language
class EvalError(ValueError):
    pass


_TOKEN = re.compile(r'\s*(?:(?P<str>"(?:[^"\\]|\\.)*")|(?P<num>\d+(?:\.\d+)?)|(?P<qfield>\'[^\']+\')'
                    r'|(?P<op>==|!=|[(),.=])|(?P<name>[A-Za-z_][A-Za-z0-9_]*))')


def _tokenize(text):
    pos, out = 0, []
    text = text.strip()
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m or m.end() == pos:
            raise EvalError(f"cannot parse eval near: {text[pos:]!r}")
        kind = m.lastgroup
        val = m.group(kind)
        if kind == "str":
            val = val[1:-1].replace('\\"', '"')
        elif kind == "qfield":
            kind, val = "name", val[1:-1]
        out.append((kind, val))
        pos = m.end()
        while pos < len(text) and text[pos].isspace():
            pos += 1
    return out


FUNCTIONS = {"lower", "upper", "coalesce", "if", "case", "isnull", "isnotnull", "len", "true"}


class _Parser:
    """expr := concat ((== | != | =) concat)? ; concat := term ('.' term)*"""

    def __init__(self, text):
        self.toks = _tokenize(text)
        self.i = 0

    def peek(self):
        return self.toks[self.i] if self.i < len(self.toks) else (None, None)

    def take(self, val=None):
        tok = self.peek()
        if tok[0] is None or (val is not None and tok[1] != val):
            raise EvalError(f"expected {val!r}, got {tok[1]!r}")
        self.i += 1
        return tok

    def parse(self):
        node = self.expr()
        if self.i != len(self.toks):
            raise EvalError(f"unexpected {self.peek()[1]!r}")
        return node

    def expr(self):
        left = self.concat()
        kind, val = self.peek()
        if kind == "op" and val in ("==", "!=", "="):
            self.take()
            return ("cmp", "!=" if val == "!=" else "==", left, self.concat())
        return left

    def concat(self):
        parts = [self.term()]
        while self.peek() == ("op", "."):
            self.take()
            parts.append(self.term())
        return parts[0] if len(parts) == 1 else ("concat", parts)

    def term(self):
        kind, val = self.take()
        if kind == "str":
            return ("lit", val)
        if kind == "num":
            return ("lit", val)
        if kind == "op" and val == "(":
            node = self.expr()
            self.take(")")
            return node
        if kind == "name":
            if self.peek() == ("op", "(") and val in FUNCTIONS:
                self.take("(")
                args = []
                if self.peek() != ("op", ")"):
                    args.append(self.expr())
                    while self.peek() == ("op", ","):
                        self.take()
                        args.append(self.expr())
                self.take(")")
                return ("call", val, args)
            if self.peek() == ("op", "("):
                raise EvalError(f"unknown function {val}()")
            return ("field", val)
        raise EvalError(f"unexpected {val!r}")


def parse_eval(text):
    return _Parser(text).parse()


def referenced_fields(text):
    """Field names an eval expression reads (used by the linter)."""
    found = []

    def walk(node):
        if node[0] == "field":
            found.append(node[1])
        elif node[0] == "cmp":
            walk(node[2])
            walk(node[3])
        elif node[0] == "concat":
            for p in node[1]:
                walk(p)
        elif node[0] == "call":
            for a in node[2]:
                walk(a)

    walk(parse_eval(text))
    return sorted(set(found))


def _ev(node, fields):
    kind = node[0]
    if kind == "lit":
        return node[1]
    if kind == "field":
        return fields.get(node[1])                       # missing field = null (None)
    if kind == "concat":
        vals = [_ev(p, fields) for p in node[1]]
        return None if any(v is None for v in vals) else "".join(str(v) for v in vals)
    if kind == "cmp":
        a, b = _ev(node[2], fields), _ev(node[3], fields)
        if a is None or b is None:
            return False                                 # null never equals anything
        return (str(a) == str(b)) if node[1] == "==" else (str(a) != str(b))
    name, args = node[1], node[2]
    if name == "true":
        return True
    if name in ("lower", "upper", "len"):
        v = _ev(args[0], fields)
        if v is None:
            return None
        return str(v).lower() if name == "lower" else str(v).upper() if name == "upper" else str(len(str(v)))
    if name == "coalesce":
        for a in args:
            v = _ev(a, fields)
            if v is not None:
                return v
        return None
    if name in ("isnull", "isnotnull"):
        v = _ev(args[0], fields)
        return (v is None) if name == "isnull" else (v is not None)
    if name == "if":
        if len(args) != 3:
            raise EvalError("if() needs 3 arguments")
        return _ev(args[1], fields) if _ev(args[0], fields) is True else _ev(args[2], fields)
    if name == "case":
        if len(args) % 2:
            raise EvalError("case() needs condition,value pairs")
        for cond, val in zip(args[0::2], args[1::2]):
            if _ev(cond, fields) is True:
                return _ev(val, fields)
        return None                                      # no branch matched = null
    raise EvalError(f"unknown function {name}()")


def eval_expr(text, fields):
    return _ev(parse_eval(text), fields)


# ============================================================================ the search-time pipeline
def _classes(stanza, prefix):
    """Settings like EXTRACT-<class> run in lexicographic order of <class>."""
    return sorted((k[len(prefix):], v) for k, v in stanza.items() if k.startswith(prefix))


def parse_alias(spec):
    """'a AS b c ASNEW d' -> [('a', 'b', overwrite), ...]"""
    words = spec.split()
    if len(words) % 3:
        raise ValueError(f"bad FIELDALIAS: {spec!r}")
    out = []
    for i in range(0, len(words), 3):
        src, kw, dst = words[i:i + 3]
        if kw.upper() not in ("AS", "ASNEW"):
            raise ValueError(f"bad FIELDALIAS keyword {kw!r}")
        out.append((src, dst, kw.upper() == "AS"))
    return out


def parse_lookup(spec):
    """'<table> <match> [AS <event_field>]... [OUTPUT|OUTPUTNEW <out> [AS <event_field>]...]'"""
    words = spec.split()
    table, rest = words[0], words[1:]
    mode, outputs, inputs = None, [], []
    target = inputs
    i = 0
    while i < len(rest):
        w = rest[i]
        if w.upper() in ("OUTPUT", "OUTPUTNEW"):
            mode, target = w.upper(), outputs
            i += 1
            continue
        if i + 2 < len(rest) and rest[i + 1].upper() == "AS":
            target.append((w, rest[i + 2]))
            i += 3
        else:
            target.append((w, w))
            i += 1
    return {"table": table, "inputs": inputs, "mode": mode or "OUTPUT", "outputs": outputs}


def apply_lookup(fields, spec, lookups, trace=None):
    """Both the automatic lookup and the `| lookup` command use this."""
    d = parse_lookup(spec) if isinstance(spec, str) else spec
    table = lookups[d["table"]]
    cs = table.get("case_sensitive_match", True)

    def norm(v):
        return str(v) if cs else str(v).lower()

    for row in table["rows"]:
        if all(fields.get(ev) is not None and norm(fields[ev]) == norm(row[col]) for col, ev in d["inputs"]):
            outs = d["outputs"] or [(c, c) for c in row if c not in {col for col, _ in d["inputs"]}]
            for col, ev in outs:
                if d["mode"] == "OUTPUTNEW" and fields.get(ev) is not None:
                    continue                             # OUTPUTNEW never overwrites
                fields[ev] = row[col]
            return True
    if trace is not None:
        trace.append(f"lookup {d['table']}: no row for " + ", ".join(f"{ev}={fields.get(ev)!r}" for _, ev in d["inputs"]))
    return False


def _match_search(fields, search):
    """Event-type search: space-separated field=value terms, all must match.
    Field values match case-insensitively, `*` is a wildcard (like a Splunk search)."""
    for term in search.split():
        if "=" not in term:
            return False
        name, value = term.split("=", 1)
        have = fields.get(name)
        values = have if isinstance(have, list) else ([have] if have is not None else [])
        if not any(fnmatch.fnmatchcase(str(v).lower(), value.lower()) for v in values):
            return False
    return True


def search_time(event, props, lookups=None, eventtypes=None, tags=None):
    """Apply knowledge objects to one raw event in Splunk's search-time order.

    Returns (fields, trace). `trace` lists the stages that ran and any silent failure
    (a calculated field that came out null, a lookup with no matching row)."""
    lookups = LOOKUPS if lookups is None else lookups
    eventtypes = EVENTTYPES if eventtypes is None else eventtypes
    tags = TAGS if tags is None else tags
    f = {k: v for k, v in event.items()}                 # index-time fields: _time, host, source, sourcetype, _raw
    stanza = props.get(event["sourcetype"], {})
    trace = []

    # 1a. EXTRACT-<class> = regex [in <field>]; lexicographic by class
    for cls, spec in _classes(stanza, "EXTRACT-"):
        regex, src_field = (spec, "_raw")
        m_in = re.match(r"^(.*) in (\w+)$", spec)
        if m_in:
            regex, src_field = m_in.group(1), m_in.group(2)
        text = f.get(src_field)
        if text is None:
            trace.append(f"extract {cls}: source field {src_field!r} does not exist yet")
            continue
        m = re.search(regex, str(text))
        if m:
            f.update({k: v for k, v in m.groupdict().items() if v is not None})
    trace.append("extract")

    # 1b. REPORT-<class>: a transform; here only the delimiter kind (DELIMS + FIELDS)
    for _cls, spec in _classes(stanza, "REPORT-"):
        parts = str(f["_raw"]).split(spec["DELIMS"])
        for name, value in zip(spec["FIELDS"], parts):
            f.setdefault(name, value.strip())
    trace.append("report")

    # 1c. automatic key=value extraction (KV_MODE defaults to auto)
    if stanza.get("KV_MODE", "auto") != "none":
        for k, v in re.findall(r'(\w+)=("[^"]*"|\S+)', str(f["_raw"])):
            f.setdefault(k, v.strip('"'))
    trace.append("kv")

    # 2. FIELDALIAS-<class>: copy a field under a second name (the original stays)
    for _cls, spec in _classes(stanza, "FIELDALIAS-"):
        for src, dst, overwrite in parse_alias(spec):
            if f.get(src) is None:
                trace.append(f"alias {src}->{dst}: {src!r} does not exist, alias did nothing")
                continue
            if overwrite or f.get(dst) is None:
                f[dst] = f[src]
    trace.append("fieldalias")

    # 3. EVAL-<field>: all calculated fields in a stanza are computed IN PARALLEL from the
    #    same snapshot, so one calculated field cannot read another one. They may
    #    overwrite an extracted field with the same name.
    snapshot = dict(f)
    results = {}
    for name, expr in _classes(stanza, "EVAL-"):
        val = eval_expr(expr, snapshot)
        results[name] = val
        if val is None:
            missing = [x for x in referenced_fields(expr) if snapshot.get(x) is None]
            trace.append(f"eval {name}: null (missing at this stage: {', '.join(missing) or 'none'})")
    for name, val in results.items():
        if val is None:
            f.pop(name, None)
        else:
            f[name] = val
    trace.append("eval")

    # 4. LOOKUP-<class>: automatic lookups
    for _cls, spec in _classes(stanza, "LOOKUP-"):
        apply_lookup(f, spec, lookups, trace)
    trace.append("lookup")

    # 5. event types: by priority, then name. They cannot see tags (tags come next).
    matched = [n for n, et in sorted(eventtypes.items(), key=lambda kv: (kv[1].get("priority", 10), kv[0]))
               if _match_search(f, et["search"])]
    if matched:
        f["eventtype"] = matched
    trace.append("eventtype")

    # 6. tags: any field=value pair, including eventtype=<name>
    found = set()
    for key, tag_list in tags.items():
        name, value = key.split("=", 1)
        have = f.get(name)
        values = have if isinstance(have, list) else [have]
        if value in [str(v) for v in values if v is not None]:
            found.update(tag_list)
    if found:
        f["tag"] = sorted(found)
    trace.append("tag")
    return f, trace


def run_search_time(events, props, lookups=None, eventtypes=None, tags=None):
    return [search_time(e, props, lookups, eventtypes, tags)[0] for e in events]


# ============================================================================ linter
def lint_knowledge_objects(props, eventtypes=None, lookups=None):
    """Find ordering mistakes BEFORE they hide data. Returns a list of strings."""
    eventtypes = EVENTTYPES if eventtypes is None else eventtypes
    lookups = LOOKUPS if lookups is None else lookups
    problems = []
    for st, stanza in sorted(props.items()):
        evals = dict(_classes(stanza, "EVAL-"))
        lookup_outputs = set()
        for _c, spec in _classes(stanza, "LOOKUP-"):
            d = parse_lookup(spec)
            outs = d["outputs"] or [(c, c) for c in lookups.get(d["table"], {}).get("rows", [{}])[0]]
            lookup_outputs.update(ev for _col, ev in outs)
        for name, expr in sorted(evals.items()):
            for ref in referenced_fields(expr):
                if ref in lookup_outputs and ref not in evals:
                    problems.append(f"{st}: EVAL-{name} reads '{ref}', which a lookup adds later "
                                    "(lookups run after calculated fields)")
                elif ref in evals and ref != name:
                    problems.append(f"{st}: EVAL-{name} reads '{ref}', another calculated field in the "
                                    "same stanza (they are computed in parallel)")
        for _c, spec in _classes(stanza, "FIELDALIAS-"):
            for src, dst, _ow in parse_alias(spec):
                if src in evals or src in lookup_outputs:
                    problems.append(f"{st}: FIELDALIAS {src} AS {dst} uses a field made later "
                                    "(aliases run before calculated fields and lookups)")
    for name, et in sorted(eventtypes.items()):
        for term in et["search"].split():
            if term.startswith("tag=") or term.startswith("tag::"):
                problems.append(f"eventtype {name}: searches '{term}', but tags are applied after "
                                "event types, so it never matches")
    return problems


# ============================================================================ macros
class MacroError(ValueError):
    pass


def _split_args(text):
    args, cur, quoted = [], "", False
    for ch in text:
        if ch == '"':
            quoted = not quoted
        if ch == "," and not quoted:
            args.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip() or args:
        args.append(cur.strip())
    return args


_MACRO_CALL = re.compile(r"`([A-Za-z_][A-Za-z0-9_]*)(?:\(([^`]*)\))?`")


def expand_macros(spl, macros, depth=0):
    """Expand `name` and `name(a,b)` like Splunk: the key is name(<arg count>), each
    $arg$ is replaced everywhere in the definition (also inside quotes), nested macros are
    expanded too. `validation` here is a regex every argument must match (Splunk itself
    uses an eval expression such as isnum($x$))."""
    if depth > 10:
        raise MacroError("macro nesting deeper than 10: is a macro calling itself?")

    def repl(m):
        name, raw_args = m.group(1), m.group(2)
        args = _split_args(raw_args) if raw_args is not None else []
        key = f"{name}({len(args)})" if args else name
        if key not in macros:
            raise MacroError(f"no macro named {key}")
        mac = macros[key]
        body = mac["definition"]
        names = mac.get("args", [])
        if len(names) != len(args):
            raise MacroError(f"{key}: definition lists {len(names)} argument names")
        for arg_name, value in zip(names, args):
            pattern = mac.get("validation", {}).get(arg_name)
            if pattern and not re.fullmatch(pattern, value):
                raise MacroError(mac.get("errormsg", f"{key}: invalid value for {arg_name}: {value!r}"))
            body = body.replace(f"${arg_name}$", value)
        return expand_macros(body, macros, depth + 1)

    return _MACRO_CALL.sub(repl, spl)


MACROS = {
    "auth_indexes": {"definition": "(index=linux OR index=vpn OR index=portal)"},
    "failed_logins(2)": {
        "definition": '`auth_indexes` tag=authentication action=failure earliest=-$window$ '
                      '| stats count by src | where count >= $threshold$',
        "args": ["window", "threshold"],
        "validation": {"threshold": r"\d+", "window": r"\d+[smhd]"},
        "errormsg": "threshold must be a whole number and window like 15m",
    },
    "loop": {"definition": "`loop`"},
}


# ============================================================================ workflow actions
def render_workflow_action(action, fields):
    """workflow_actions.conf-style: type=link (GET or POST) or type=search.
    Returns None when the event lacks the fields the action needs (Splunk hides it)."""
    for need in action.get("fields", ["*"]):
        if need != "*" and not any(fnmatch.fnmatchcase(k, need) and fields.get(k) is not None for k in fields):
            return None

    def fill(template, encode):
        def sub(m):
            v = fields.get(m.group(1))
            if v is None:
                return ""
            v = v[0] if isinstance(v, list) else v
            return quote(str(v), safe="") if encode else str(v)
        return re.sub(r"\$([A-Za-z_][A-Za-z0-9_]*)\$", sub, template)

    if action["type"] == "link":
        method = action.get("link.method", "get").lower()
        out = {"label": fill(action["label"], False), "method": method.upper(), "url": fill(action["link.uri"], True)}
        if method == "post":
            out["body"] = {k: fill(v, False) for k, v in action.get("link.postargs", {}).items()}
        return out
    if action["type"] == "search":
        return {"label": fill(action["label"], False), "search": fill(action["search.search_string"], False)}
    raise ValueError(f"unknown workflow action type {action['type']!r}")


WORKFLOW_ACTIONS = {
    "ip_reputation_get": {"type": "link", "label": "Check $src$ reputation", "fields": ["src"],
                          "link.method": "get", "link.uri": "https://ti.example.com/ip?q=$src$"},
    "open_ticket_post": {"type": "link", "label": "Open ticket for $user$", "fields": ["user", "src"],
                         "link.method": "post", "link.uri": "https://tickets.example.com/new",
                         "link.postargs": {"summary": "Login failures for $user$ from $src$", "queue": "soc"}},
    "pivot_search": {"type": "search", "label": "All auth events from $src$", "fields": ["src"],
                     "search.search_string": 'tag=authentication src="$src$" earliest=-24h'},
}


# ============================================================================ CIM Authentication checker
CIM_AUTH = {
    "required_tag": "authentication",
    "fields": ["action", "app", "src", "dest", "user"],
    "action_values": {"success", "failure", "pending", "error"},
}


def check_cim_authentication(events, auth_sourcetypes=("fake:sshd", "fake:vpn", "fake:portal")):
    """Does each login event fit the CIM Authentication data model? (subset of its fields)"""
    rows, ok = [], 0
    for e in events:
        if e.get("sourcetype") not in auth_sourcetypes:
            continue
        problems = []
        if CIM_AUTH["required_tag"] not in (e.get("tag") or []):
            problems.append("no tag=authentication (the data model will not see it)")
        for name in CIM_AUTH["fields"]:
            if e.get(name) in (None, ""):
                problems.append(f"missing {name}")
        if e.get("action") not in (None, "") and e["action"] not in CIM_AUTH["action_values"]:
            problems.append(f"action={e['action']!r} is not one of {sorted(CIM_AUTH['action_values'])}")
        ok += not problems
        rows.append({"sourcetype": e["sourcetype"], "_time": e["_time"], "problems": problems})
    return {"checked": len(rows), "compliant": ok, "rows": rows}


def failed_logins_by_src(events):
    """What `| tstats count from datamodel=Authentication where Authentication.action=failure
    by Authentication.src` would see: only tagged, normalized events."""
    counts = {}
    for e in events:
        if "authentication" in (e.get("tag") or []) and e.get("action") == "failure":
            key = e.get("src") or "(no src)"
            counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items()))


# ============================================================================ demo
def _report(title, props, eventtypes):
    events = [search_time(e, props, eventtypes=eventtypes) for e in RAW_EVENTS]
    fields = [f for f, _t in events]
    cim = check_cim_authentication(fields)
    print(f"== {title} ==")
    print(f"CIM Authentication: {cim['compliant']}/{cim['checked']} events compliant")
    for row in cim["rows"]:
        if row["problems"]:
            print(f"  {row['sourcetype']:<12} {row['_time']}  {'; '.join(row['problems'])}")
    print("failed logins by src (data model view):", failed_logins_by_src(fields))
    vip = [f"{f.get('user')}@{f['sourcetype']}" for f in fields if "vip" in (f.get("tag") or [])]
    print("tag=vip events:", vip)
    flags = [f"{f['ssh_status']}->{f['is_failure']}" for f in fields if "is_failure" in f]
    if flags:
        print("EVAL-is_failure on sshd (wrong, no warning):", flags)
    silent = sorted({t for _f, tr in events for t in tr if ":" in t})
    if silent:
        print("silent failures in the trace:")
        for t in silent:
            print("  -", t)
    return fields


def main():
    print("search-time order:", " -> ".join(ORDER))
    print()
    _report("NAIVE config (looks fine, hides data)", PROPS_NAIVE, EVENTTYPES_NAIVE)
    print("lint:")
    for p in lint_knowledge_objects(PROPS_NAIVE, EVENTTYPES_NAIVE):
        print("  -", p)
    print()
    fixed = _report("FIXED config", PROPS_FIXED, EVENTTYPES)
    print("lint:", lint_knowledge_objects(PROPS_FIXED) or "no problems")
    print()
    print("== macro expansion ==")
    print(expand_macros("`failed_logins(15m,3)`", MACROS))
    try:
        expand_macros("`failed_logins(15m,three)`", MACROS)
    except MacroError as exc:
        print("rejected:", exc)
    print()
    print("== workflow actions on the first VPN failure ==")
    vpn = next(f for f in fixed if f["sourcetype"] == "fake:vpn")
    for name in ("ip_reputation_get", "open_ticket_post", "pivot_search"):
        print(f"{name}: {render_workflow_action(WORKFLOW_ACTIONS[name], vpn)}")


if __name__ == "__main__":
    main()
