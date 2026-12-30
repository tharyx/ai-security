"""Tests for cert_scope.py (lesson 03, sections 2.9 and 2.10). Run from the repo root:
    .venv/Scripts/python -m pytest cybersecurity-track/03-security-foundations -p no:cacheprovider -k cert_scope
"""

from aisec_lab import load_lab_module

cs = load_lab_module(__file__, "cert_scope")


def test_wildcard_matches_exactly_one_label():
    assert cs.name_matches("*.shop.example", "www.shop.example")
    assert cs.name_matches("*.shop.example", "WWW.Shop.Example.")  # case and trailing dot
    assert not cs.name_matches("*.shop.example", "shop.example")  # not the apex
    assert not cs.name_matches("*.shop.example", "api.eu.shop.example")  # not two levels


def test_invalid_wildcards_never_match():
    for bad in ("f*.shop.example", "www.*.example", "*.example", "*"):
        assert not cs.is_valid_pattern(bad)
        assert not cs.name_matches(bad, "files.shop.example")


def test_exact_names_and_kinds():
    assert cs.name_matches("login.shop.example", "login.shop.example")
    assert not cs.name_matches("login.shop.example", "pay.shop.example")
    assert [cs.kind(c) for c in cs.CERTS] == [
        "wildcard", "single-name", "SAN (multi-name)", "SAN (multi-name)", "wildcard"]


def test_blast_radius_of_the_leaked_wildcard():
    c1 = cs.CERTS[0]
    assert cs.blast_radius(c1) == [
        "blog.shop.example", "dev.shop.example", "files.shop.example",
        "login.shop.example", "pay.shop.example", "www.shop.example"]
    assert "shop.example" not in cs.blast_radius(c1)


def test_expected_findings_on_the_fake_estate():
    got = [(f.code, f.cert) for f in cs.review()]
    assert got == [("CS-01", "C1"), ("CS-02", "C1"), ("CS-03", "C4"), ("CS-04", "C5")]


def test_fix_replaces_wildcard_with_single_names():
    fixed = [{"id": "W" + h.split(".")[0], "sans": [h], "validation": "OV", "deployed_on": [h]}
             for h in ("www.shop.example", "blog.shop.example", "dev.shop.example")]
    assert cs.review(fixed) == []
