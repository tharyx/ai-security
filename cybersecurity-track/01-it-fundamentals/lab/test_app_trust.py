"""Tests for the installer and browser-extension trust checker (A+ Core 2 1.10, 2.11).

Run: python -m pytest cybersecurity-track/01-it-fundamentals
"""

import pytest

from aisec_lab import load_lab_module

at = load_lab_module(__file__, "app_trust")

GOOD = b"FAKE build for the tests"


def _inst(**kw):
    base = dict(name="App", channel="software_center", file_bytes=GOOD,
                published_sha256=at.sha256_hex(GOOD), signed=True,
                signer="Example Ltd", expected_signer="Example Ltd")
    base.update(kw)
    return at.Installer(**base)


def _texts(rep):
    return " | ".join(t for _, t in rep.findings)


# ---------------------------------------------------------------- installers

def test_clean_install_is_ok():
    rep = at.check_install(_inst(), at.Device())
    assert rep.verdict == "OK" and rep.findings == []


def test_hash_mismatch_blocks():
    rep = at.check_install(_inst(file_bytes=b"FAKE tampered build"), at.Device())
    assert rep.verdict == "BLOCK" and "does not match" in _texts(rep)


def test_published_hash_compare_ignores_case():
    rep = at.check_install(_inst(published_sha256=at.sha256_hex(GOOD).upper()), at.Device())
    assert rep.verdict == "OK"


@pytest.mark.parametrize("channel", ["email_attachment", "search_ad", "chat_link"])
def test_untrusted_channels_block(channel):
    assert at.check_install(_inst(channel=channel), at.Device()).verdict == "BLOCK"


def test_wrong_signer_blocks_even_from_vendor_site():
    rep = at.check_install(_inst(channel="vendor_site", signer="Someone Else Example"), at.Device())
    assert rep.verdict == "BLOCK" and "expected 'Example Ltd'" in _texts(rep)


def test_unsigned_is_review_from_trusted_channel_but_block_from_unknown():
    assert at.check_install(_inst(signed=False), at.Device()).verdict == "REVIEW"
    assert at.check_install(_inst(signed=False, channel="mystery"), at.Device()).verdict == "BLOCK"


def test_64_bit_app_on_32_bit_os_fails_but_32_bit_app_on_64_bit_runs():
    assert at.check_install(_inst(arch=64), at.Device(arch=32)).verdict == "FAILS REQUIREMENTS"
    assert at.check_install(_inst(arch=32), at.Device(arch=64)).verdict == "OK"


def test_gpu_vram_ram_storage_token_and_os_requirements():
    inst = _inst(needs_dedicated_gpu=True, min_vram_gb=4, min_ram_gb=32, min_storage_gb=50,
                 needs_hardware_token=True, supported_os=("macos",))
    rep = at.check_install(inst, at.Device(ram_gb=8, free_storage_gb=10))
    text = _texts(rep)
    assert rep.verdict == "FAILS REQUIREMENTS"
    for word in ("dedicated graphics", "VRAM", "RAM", "free", "hardware token", "not in the supported list"):
        assert word in text


def test_block_outranks_requirements_and_findings_sorted():
    rep = at.check_install(_inst(channel="search_ad", arch=64), at.Device(arch=32))
    assert rep.verdict == "BLOCK"
    ranks = [at.RANK[level] for level, _ in rep.findings]
    assert ranks == sorted(ranks, reverse=True)


def test_network_impact_and_admin_are_review():
    rep = at.check_install(_inst(size_mb=1024, needs_admin=True), at.Device(), devices=100)
    assert rep.verdict == "REVIEW"
    assert "100 GB across 100 devices" in _texts(rep) and "admin rights" in _texts(rep)


def test_no_published_hash_is_review():
    assert at.check_install(_inst(published_sha256=""), at.Device()).verdict == "REVIEW"


# ---------------------------------------------------------------- extensions

def test_minimal_store_extension_is_low():
    r = at.score_extension({"name": "x", "permissions": ["storage", "activeTab"]}, "store")
    assert (r.score, r.level) == (0, "LOW")


def test_cookies_plus_all_urls_is_session_hijack_risk():
    r = at.score_extension({"name": "x", "permissions": ["cookies"], "host_permissions": ["<all_urls>"]})
    assert r.score == 15 + 30 + 15 and r.level == "HIGH"
    assert any("session hijack" in x for x in r.reasons)


def test_broad_content_script_counts_without_host_permissions():
    r = at.score_extension({"name": "x", "content_scripts": [{"matches": ["*://*/*"]}]})
    assert r.score == 20 and r.level == "LOW"


def test_sideloaded_self_updating_extension_scores_higher_than_store_copy():
    m = {"name": "x", "permissions": ["tabs"], "update_url": "https://upd.example.test/x"}
    assert at.score_extension(m, "sideloaded").score - at.score_extension(m, "store").score == 25
    assert at.score_extension(m, "enterprise").score == 10   # IT-managed: update_url not penalised


def test_unknown_permission_is_not_free_and_unknown_source_rejected():
    assert at.score_extension({"name": "x", "permissions": ["someNewApi"]}).score == 5
    with pytest.raises(ValueError):
        at.score_extension({"name": "x"}, "torrent")


@pytest.mark.parametrize("ext,expected", [
    ("forced", "force-installed"), ("ok", "allowed"), ("other", "blocked"),
])
def test_policy_block_all_with_allow_and_force_lists(ext, expected):
    assert at.policy_decision(ext, ["*"], ["ok", "forced"], ["forced"]) == expected


def test_policy_without_lists_leaves_it_to_the_user():
    assert at.policy_decision("anything").startswith("allowed (no policy")


def test_demo_runs(capsys):
    at.main()
    out = capsys.readouterr().out
    assert "NoteTaker 5.2 (search ad): BLOCK" in out
    assert "PDF Helper Pro" in out and "CRITICAL policy: blocked" in out
    assert "policy: force-installed" in out
