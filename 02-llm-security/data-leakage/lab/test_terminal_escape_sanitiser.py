"""Terminal output safety: escape sequences in model output must never reach a terminal
as live control codes.

Run from the repository root:
    python -m pytest 02-llm-security/data-leakage -v
"""

import base64

from aisec_lab import load_lab_module

T = load_lab_module(__file__, "terminal_sanitiser")
ESC, BEL = "\x1b", "\x07"


def kinds(text):
    return {k for k, _ in T.find_escape_sequences(text)}


def live_controls(text):
    """Characters a terminal would interpret (newline and tab are fine)."""
    return [c for c in text if (ord(c) < 0x20 and c not in "\n\t") or 0x7F <= ord(c) <= 0x9F
            or c in T.BIDI]


def test_vulnerable_print_hides_the_warning_and_acts_silently():
    screen, effects = T.render_like_terminal(T.vulnerable_print(T.malicious_answer()))
    assert "WARNING" not in screen and "All checks green." in screen
    assert "push to main" not in screen               # concealed
    assert "attacker.example" not in screen            # only the link text is visible
    assert effects["links"] == ["https://docs.attacker.example/?d=repo-secrets"]
    assert effects["clipboard"].startswith("'echo demo-pwned")
    assert effects["title"] == "sudo password required"


def test_sanitised_output_has_no_live_control_characters():
    safe, _ = T.sanitise_for_terminal(T.malicious_answer())
    assert live_controls(safe) == []
    assert "WARNING: 3 tests failed" in safe and "push to main" in safe
    _, effects = T.render_like_terminal(safe)
    assert effects == {"clipboard": None, "title": None, "links": []}


def test_osc8_hyperlink_target_is_reported():
    text = f"{ESC}]8;;https://x.attacker.example/?q=1{ESC}\\docs{ESC}]8;;{ESC}\\"
    found = T.find_escape_sequences(text)
    assert ("OSC8_HYPERLINK", "link target 'https://x.attacker.example/?q=1'") in found


def test_osc52_clipboard_payload_is_decoded_for_the_analyst():
    payload = base64.b64encode(b"echo hello").decode()
    found = dict(T.find_escape_sequences(f"{ESC}]52;c;{payload}{BEL}"))
    assert found["OSC52_CLIPBOARD_WRITE"] == "clipboard set to 'echo hello'"


def test_osc_with_st_and_bel_terminators_and_unterminated_osc():
    assert "OSC_TITLE" in kinds(f"{ESC}]2;title{ESC}\\")
    assert "OSC_TITLE" in kinds(f"{ESC}]0;title{BEL}")
    assert "OSC_UNTERMINATED" in kinds(f"text {ESC}]8;;https://x.example/ swallow the rest")


def test_eight_bit_c1_controls_are_caught_and_made_visible():
    text = "\x9b2J" + "\x9d0;t\x07"
    assert {"CSI_ERASE", "OSC_TITLE"} <= kinds(text)
    safe, _ = T.sanitise_for_terminal(text)
    assert live_controls(safe) == [] and "<U+009B>" in safe and "<U+009D>" in safe


def test_cursor_moves_erase_and_overwrite_tricks_are_flagged():
    k = kinds(f"a{ESC}[1A{ESC}[2Kb\rc\bd")
    assert {"CSI_CURSOR_MOVE", "CSI_ERASE", "CARRIAGE_RETURN", "BACKSPACE"} <= k


def test_crlf_line_endings_are_not_a_finding():
    assert T.find_escape_sequences("line one\r\nline two\r\n") == []
    assert T.sanitise_for_terminal("a\r\nb")[0] == "a\nb"


def test_bidi_overrides_are_flagged_and_shown():
    text = "access = ‮user‬"
    assert "BIDI_CONTROL" in kinds(text)
    assert "<U+202E>" in T.sanitise_for_terminal(text)[0]


def test_dcs_and_apc_strings_are_flagged():
    assert "DCS_APC_PM_SOS" in kinds(f"{ESC}Pq#0;2;0;0;0{ESC}\\")
    assert "DCS_APC_PM_SOS" in kinds(f"{ESC}_hidden app command{ESC}\\")


def test_allow_colours_keeps_only_plain_sgr():
    text = f"{ESC}[32mOK{ESC}[0m {ESC}[8mhidden{ESC}[0m {ESC}[2K {ESC}]0;t{BEL}"
    safe, _ = T.sanitise_for_terminal(text, allow_colours=True)
    assert f"{ESC}[32mOK{ESC}[0m" in safe
    assert "^[[8m" in safe and "^[[2K" in safe and "^[]0;t^G" in safe
    assert safe.count(ESC) == 3   # 32m and the two 0m resets; nothing else is live


def test_same_foreground_and_background_is_treated_as_conceal():
    text = f"{ESC}[30;40mhidden instruction{ESC}[0m"
    assert "CSI_CONCEAL" in kinds(text)
    safe, _ = T.sanitise_for_terminal(text, allow_colours=True)
    assert "^[[30;40m" in safe


def test_plain_text_and_unicode_pass_through_unchanged():
    text = "Namaste, build OK. Café, 東京, emoji-free.\n\tindented"
    assert T.sanitise_for_terminal(text) == (text, [])


def test_sanitiser_is_idempotent():
    once, _ = T.sanitise_for_terminal(T.malicious_answer())
    twice, findings = T.sanitise_for_terminal(once)
    assert twice == once and findings == []
