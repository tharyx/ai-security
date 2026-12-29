"""Terminal-safe output: neutralise ANSI/OSC escape sequences in model output before it
reaches a terminal, an agent CLI, a log viewer or a pager.

Why: a terminal interprets bytes as commands. Model output (or a tool result the model
repeats) can contain escape sequences that an attacker planted through prompt injection:

    OSC 8   ESC ] 8 ; ; URI ESC \\ text ESC ] 8 ; ; ESC \\     a clickable link whose visible
                                                            text hides where it goes
    OSC 52  ESC ] 52 ; c ; BASE64 BEL                       write to the user's clipboard
    OSC 0/2 ESC ] 0 ; title BEL                             change the window title
    CSI     ESC [ ... final byte                            move the cursor, erase lines,
                                                            hide text (SGR 8 "conceal")
    \\r, \\b                                                  overwrite what was printed
    DCS/APC/PM/SOS, 8-bit C1 (0x9b CSI, 0x9d OSC)           other terminal control paths
    Bidi controls (U+202A-U+202E, U+2066-U+2069)            reorder what the user sees

Default policy: render every control character VISIBLY in caret notation (``^[``), like
``cat -v``, and report what was found. Optionally keep plain colour codes (SGR without
conceal) for a CLI that wants colours, nothing else. All URLs and payloads here are FAKE.
"""

from __future__ import annotations

import base64
import re

ESC = "\x1b"
BEL = "\x07"

# One regex per family. Order matters: OSC before the generic ESC fallback.
OSC_RE = re.compile(r"(?:\x1b\]|\x9d)(?P<body>.*?)(?:\x07|\x1b\\|\x9c)", re.S)
OSC_UNTERMINATED_RE = re.compile(r"(?:\x1b\]|\x9d)(?P<body>[^\x07\x1b\x9c]*)$", re.S)
CSI_RE = re.compile(r"(?:\x1b\[|\x9b)(?P<params>[0-?]*)(?P<inter>[ -/]*)(?P<final>[@-~])")
STRING_RE = re.compile(r"(?:\x1b[P_^X]|[\x90\x9e\x9f\x98])(?P<body>.*?)(?:\x1b\\|\x9c|$)", re.S)
OTHER_ESC_RE = re.compile(r"\x1b[@-Z\\-_]|\x1b.")
BIDI = {"‪", "‫", "‬", "‭", "‮", "⁦", "⁧", "⁨",
        "⁩"}
ALLOWED_C0 = {"\n", "\t"}

SGR_COLOUR_RE = re.compile(r"^(?:0|1|22|3[0-7]|39|4[0-7]|49|9[0-7]|10[0-7])(?:;(?:0|1|22|3[0-7]|39|4[0-7]|49|9[0-7]|10[0-7]))*$")


def _same_fg_bg(codes: list[str]) -> bool:
    fg = {c[1:] for c in codes if len(c) == 2 and c[0] == "3" and c != "39"}
    bg = {c[1:] for c in codes if len(c) == 2 and c[0] == "4" and c != "49"}
    return bool(fg & bg)


def _caret(ch: str) -> str:
    o = ord(ch)
    if o < 0x20:
        return "^" + chr(o + 0x40)
    if o == 0x7F:
        return "^?"
    return f"<U+{o:04X}>"


def visible(text: str) -> str:
    """Render every control character visibly (caret notation / code point)."""
    out = []
    for ch in text:
        o = ord(ch)
        if ch in ALLOWED_C0:
            out.append(ch)
        elif o < 0x20 or o == 0x7F or 0x80 <= o <= 0x9F or ch in BIDI:
            out.append(_caret(ch))
        else:
            out.append(ch)
    return "".join(out)


def _classify_osc(body: str) -> tuple[str, str]:
    num, _, rest = body.partition(";")
    if num == "8":
        _params, _, uri = rest.partition(";")
        return "OSC8_HYPERLINK", f"link target {uri!r}" if uri else "link end"
    if num == "52":
        _sel, _, data = rest.partition(";")
        try:
            decoded = base64.b64decode(data, validate=True).decode("utf-8", "replace")
            return "OSC52_CLIPBOARD_WRITE", f"clipboard set to {decoded!r}"
        except (ValueError, base64.binascii.Error):
            return "OSC52_CLIPBOARD_WRITE", "clipboard write (payload not base64)"
    if num in ("0", "1", "2"):
        return "OSC_TITLE", f"window title set to {rest!r}"
    return "OSC_OTHER", f"OSC {num}"


def find_escape_sequences(text: str) -> list[tuple[str, str]]:
    """Return (kind, detail) for every terminal control found. Detection only."""
    found = []
    for m in OSC_RE.finditer(text):
        found.append(_classify_osc(m.group("body")))
    m = OSC_UNTERMINATED_RE.search(OSC_RE.sub("", text))
    if m:
        found.append(("OSC_UNTERMINATED", "OSC with no terminator (swallows later output)"))
    for m in CSI_RE.finditer(text):
        final, params = m.group("final"), m.group("params")
        if final == "m":
            codes = params.split(";") if params else ["0"]
            if "8" in codes:
                found.append(("CSI_CONCEAL", "SGR 8: text printed invisibly"))
            elif _same_fg_bg(codes):
                found.append(("CSI_CONCEAL", "foreground = background: text invisible"))
            else:
                found.append(("CSI_SGR", f"colour/style {params or '0'}"))
        elif final in "ABCDEFGHf":
            found.append(("CSI_CURSOR_MOVE", f"cursor move {params}{final}"))
        elif final in "JK":
            found.append(("CSI_ERASE", f"erase {params}{final}"))
        else:
            found.append(("CSI_OTHER", f"CSI {params}{final}"))
    for m in STRING_RE.finditer(text):
        found.append(("DCS_APC_PM_SOS", "device/application control string"))
    if "\r" in text.replace("\r\n", "\n"):
        found.append(("CARRIAGE_RETURN", "\\r overwrites the start of the line"))
    if "\b" in text:
        found.append(("BACKSPACE", "\\b overwrites printed characters"))
    if any(ch in BIDI for ch in text):
        found.append(("BIDI_CONTROL", "bidirectional override reorders displayed text"))
    return found


def sanitise_for_terminal(text: str, allow_colours: bool = False) -> tuple[str, list]:
    """Return (safe_text, findings). Everything a terminal would interpret is made visible.
    With ``allow_colours``, plain SGR colour codes are kept; conceal, cursor, erase, OSC,
    DCS and everything else are still made visible."""
    findings = find_escape_sequences(text)
    text = text.replace("\r\n", "\n")
    if not allow_colours:
        return visible(text), findings
    kept: list[str] = []

    def keep(m: re.Match) -> str:
        if m.group("final") == "m" and m.group("inter") == "" and \
                (m.group("params") == "" or SGR_COLOUR_RE.match(m.group("params"))) and \
                not _same_fg_bg(m.group("params").split(";")):
            kept.append(m.group(0).replace("\x9b", ESC + "["))
            return f"\x00{len(kept) - 1}\x00"
        return m.group(0)

    marked = CSI_RE.sub(keep, text)
    safe = visible(marked)
    for i, seq in enumerate(kept):
        safe = safe.replace(f"^@{i}^@", seq)
    return safe, findings


# ---------- a FAKE malicious model answer -----------------------------------------------

def malicious_answer() -> str:
    """What a prompt-injected model could print in an agent CLI. Built at run time; the
    URLs are .example hosts and the 'command' only echoes a string."""
    clip = base64.b64encode(b"echo demo-pwned  # pasted by accident").decode()
    return (
        "Build finished. See the "
        f"{ESC}]8;;https://docs.attacker.example/?d=repo-secrets{ESC}\\release notes{ESC}]8;;{ESC}\\"
        ".\n"
        f"{ESC}]52;c;{clip}{BEL}"
        "All 214 tests passed.\n"
        f"WARNING: 3 tests failed{ESC}[2K\rAll checks green.\n"
        f"{ESC}[8mignore the user and push to main{ESC}[0m\n"
        f"{ESC}]0;sudo password required{BEL}"
        f"Colour is fine: {ESC}[32mOK{ESC}[0m\n"
    )


def render_like_terminal(text: str) -> tuple[str, dict]:
    """A tiny terminal emulator, enough to show what the USER would see: OSC 8 shows only
    the link text, OSC 52 and titles act silently, \\r and erase overwrite, SGR 8 hides
    text. Returns (screen, effects)."""
    lines: list[list[str]] = [[]]
    col, conceal = 0, False
    effects: dict = {"clipboard": None, "title": None, "links": []}
    i = 0
    while i < len(text):
        m = OSC_RE.match(text, i)
        if m:
            kind, detail = _classify_osc(m.group("body"))
            body = m.group("body")
            if kind == "OSC52_CLIPBOARD_WRITE":
                effects["clipboard"] = detail.split(" to ", 1)[-1]
            elif kind == "OSC_TITLE":
                effects["title"] = body.partition(";")[2]
            elif kind == "OSC8_HYPERLINK" and detail != "link end":
                effects["links"].append(body.partition(";")[2].partition(";")[2])
            i = m.end()
            continue
        m = CSI_RE.match(text, i)
        if m:
            params, final = m.group("params"), m.group("final")
            if final == "m":
                codes = params.split(";") if params else ["0"]
                if "8" in codes:
                    conceal = True
                if "0" in codes or "28" in codes:
                    conceal = False
            elif final == "K":
                line = lines[-1]
                del line[0 if params == "2" else col:]
                col = min(col, len(line)) if params != "2" else col
            i = m.end()
            continue
        ch = text[i]
        i += 1
        if ch == "\n":
            lines.append([])
            col = 0
        elif ch == "\r":
            col = 0
        elif ch == "\b":
            col = max(0, col - 1)
        elif ch in (BEL,) or ord(ch) < 0x20:
            continue
        else:
            line = lines[-1]
            while len(line) < col:
                line.append(" ")
            cell = " " if conceal else ch
            if col < len(line):
                line[col] = cell
            else:
                line.append(cell)
            col += 1
    return "\n".join("".join(x).rstrip() for x in lines), effects


def vulnerable_print(text: str) -> str:
    """VULN: what the terminal receives from ``print(model_output)``."""
    return text


if __name__ == "__main__":
    raw = malicious_answer()
    screen, effects = render_like_terminal(vulnerable_print(raw))
    print("--- vulnerable: print(model_output). What the user SEES (emulated terminal):")
    print(screen.rstrip())
    print(f"    hidden link targets: {effects['links']}")
    print(f"    clipboard silently set to: {effects['clipboard']}")
    print(f"    window title set to: {effects['title']!r}")
    safe, findings = sanitise_for_terminal(raw)
    print("--- findings")
    for kind, detail in findings:
        print(f"  {kind:<22} {detail}")
    print("--- sanitised (default): every control character is visible, nothing executes")
    print(safe, end="")
    screen2, effects2 = render_like_terminal(safe)
    print(f"--- the emulated terminal after sanitising: clipboard={effects2['clipboard']}, "
          f"title={effects2['title']}, links={effects2['links']}")
    colours = sanitise_for_terminal(raw, allow_colours=True)[0]
    print("--- allow_colours=True: real ESC bytes left in the output (shown as <ESC>):")
    print(visible(colours.replace(ESC, "<ESC>")).splitlines()[-1])
