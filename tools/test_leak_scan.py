"""Tests for tools/leak_scan.py. Run from the repo root:
    .venv/Scripts/python -m pytest tools -p no:cacheprovider

Every "real-looking" value below is FAKE and is built at runtime from pieces, so this file
itself stays clean when the leak scan runs over the repository.
"""

import os
import subprocess
import tempfile
import uuid
from pathlib import Path

import pytest

from aisec_lab import load_lab_module

ls = load_lab_module(__file__, "leak_scan")

FAKE_ORG = "northwind" + "-fake"
PUBLIC_IP = ".".join(["11", "22", "33", "44"])
PUBLIC_IP6 = ":".join(["2a00", "1450", "4001", "81b"]) + "::200e"
REAL_LOOKING_EMAIL = "jane.doe" + "@" + FAKE_ORG + ".com"
REAL_LOOKING_HOST = "vpn01." + FAKE_ORG + ".com"
INTERNAL_HOST = "dc01" + ".corp" + ".local"
RANDOM_GUID = str(uuid.uuid5(uuid.NAMESPACE_DNS, FAKE_ORG))


def shipped_cfg(**kw):
    cfg = ls.Config(**kw)
    ls.load_allowlist(ls.DEFAULT_ALLOWLIST, cfg)
    return cfg


def cats(line, cfg=None):
    return [c for c, *_ in ls.scan_line(line, cfg or shipped_cfg())]


# ---- GUIDs ---------------------------------------------------------------------------------

@pytest.mark.parametrize("guid", [
    "00000000-0000-0000-0000-000000000000",
    "00000000-0000-0000-0000-000000000001",
    "11111111-1111-1111-1111-111111111111",
    "123e4567-e89b-12d3-a456-426614174000",
    "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
])
def test_placeholder_guids_are_not_findings(guid):
    assert cats(f"tenant_id = '{guid}'") == []


def test_random_looking_guid_is_a_finding():
    assert cats(f"tenant_id = '{RANDOM_GUID}'") == ["guid"]


def test_strict_mode_reports_placeholder_guids_too():
    assert cats("id 11111111-1111-1111-1111-111111111111", shipped_cfg(strict=True)) == ["guid"]


# ---- e-mail --------------------------------------------------------------------------------

@pytest.mark.parametrize("addr", ["analyst@example.com", "a.b@mail.example.net",
                                  "x@example.org", "soc@bank.example", "u@host.test",
                                  "aes256-gcm@openssh.com"])
def test_reserved_and_allowlisted_emails_are_fine(addr):
    assert cats(f"contact {addr} today") == []


def test_real_looking_email_is_a_finding():
    assert cats(f"owner: {REAL_LOOKING_EMAIL}") == ["email"]


def test_code_that_looks_like_an_email_is_ignored():
    assert cats("value = schema@inputSchema.properties.q.default") == []


# ---- IP addresses -------------------------------------------------------------------------

@pytest.mark.parametrize("ip", ["192.0.2.10", "198.51.100.7", "203.0.113.5", "2001:db8::1",
                                "10.1.2.3", "192.168.1.20", "127.0.0.1", "::1", "169.254.169.254",
                                "255.255.255.0", "0.0.0.0"])
def test_documentation_private_and_reserved_ranges_are_allowed_by_default(ip):
    assert cats(f"src={ip} ok") == []


def test_public_ipv4_and_ipv6_are_findings():
    assert cats(f"egress {PUBLIC_IP}") == ["ip"]
    assert cats(f"egress {PUBLIC_IP6}") == ["ip"]


def test_flagging_a_category_makes_private_ranges_findings():
    cfg = shipped_cfg()
    cfg.allowed_ip_categories -= {"private"}
    assert cats("db at 10.20.30.40", cfg) == ["ip"]


def test_times_macs_versions_and_patterned_values_are_not_ips():
    assert cats("at 10:00:00 mac 00:1A:2B:3C:4D:5E version 4.10.12.200.1") == []
    assert cats("Struts 2.5.10.1 and requirement 3.3.1.2") == []      # patterned heuristic
    assert cats("public resolver 8.8.8.8") == []                        # allowlisted


# ---- hostnames ----------------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    "https://portal.example.com/login", "mail.example.net", "sso.bank.example",
    "api.service.test", "x.invalid", "app.localhost", "https://github.com/owasp/x",
    "see https://learn.microsoft.com/entra/", "os.path.join(a, b)", "self.org = org",
    "run demo.py then notes.md", "ci.example.internal",
])
def test_reserved_allowlisted_and_code_names_are_fine(text):
    assert cats(text) == []


def test_real_looking_hostname_and_internal_hostname_are_findings():
    assert cats(f"connect to {REAL_LOOKING_HOST}") == ["hostname"]
    assert cats(f"https://{REAL_LOOKING_HOST}/admin") == ["hostname"]
    assert cats(f"join {INTERNAL_HOST}") == ["internal"]


def test_host_entries_are_exact_but_domain_entries_cover_subdomains():
    assert cats("s3.amazonaws.com") == []                              # host: exact entry
    assert cats(f"{FAKE_ORG}-prod.s3.amazonaws.com") == ["hostname"]   # a tenant name: report
    assert cats("docs.github.com") == []                               # domain: covers subdomains


# ---- denylist (private, outside the repo) -------------------------------------------------

def test_denylist_inside_the_repo_is_refused():
    with tempfile.TemporaryDirectory() as repo:
        cfg = ls.Config()
        with pytest.raises(ls.ConfigError, match="inside the repository"):
            ls.load_denylist(Path(repo) / "deny.txt", Path(repo), cfg)


def test_denylist_terms_are_found_and_masked():
    with tempfile.TemporaryDirectory() as repo, tempfile.TemporaryDirectory() as outside:
        deny = Path(outside) / "deny.txt"
        deny.write_text("# my real names\n" + FAKE_ORG + "\nre:tenant-[0-9]{4}\n", encoding="utf-8")
        cfg = shipped_cfg()
        ls.load_denylist(deny, Path(repo), cfg)
        found = ls.scan_text("notes.md", f"Ask the {FAKE_ORG.upper()} team; tenant-4821 is ours",
                             cfg)
        assert [f.category for f in found] == ["denylist", "denylist"]
        assert FAKE_ORG not in found[0].preview.lower()
        assert "4821" not in found[0].preview


def test_main_refuses_a_denylist_path_inside_the_repo(capsys, monkeypatch):
    inside = ls.TOOLS_DIR.parent / "not-here-denylist.txt"           # never created
    monkeypatch.setenv(ls.DENYLIST_ENV, str(inside))
    with tempfile.TemporaryDirectory() as d:
        assert ls.main([d, "--repo", str(ls.TOOLS_DIR.parent)]) == 2
    assert "refusing denylist inside the repository" in capsys.readouterr().err
    assert not inside.exists()


# ---- output, masking, exit codes ----------------------------------------------------------

def test_findings_have_file_line_and_a_masked_preview():
    found = ls.scan_text("a/b.md", f"line one\nmail {REAL_LOOKING_EMAIL} now\n", shipped_cfg())
    assert len(found) == 1
    f = found[0]
    assert (f.path, f.line, f.category) == ("a/b.md", 2, "email")
    assert REAL_LOOKING_EMAIL not in f.preview and f.render().startswith("a/b.md:2: [email]")


def test_inline_ignore_marker_skips_the_line():
    text = f"egress {PUBLIC_IP}  # leak-scan: ignore (teaching example)\n"
    assert ls.scan_text("x.md", text, shipped_cfg()) == []


def test_exit_code_is_1_with_findings_and_0_when_clean(capsys, monkeypatch):
    monkeypatch.delenv(ls.DENYLIST_ENV, raising=False)
    with tempfile.TemporaryDirectory() as d:
        Path(d, "clean.md").write_text("host api.example.com ip 192.0.2.1\n", encoding="utf-8")
        assert ls.main([d]) == 0
        Path(d, "dirty.md").write_text(f"vpn {REAL_LOOKING_HOST} {PUBLIC_IP}\n", encoding="utf-8")
        assert ls.main([d]) == 1
    out = capsys.readouterr().out
    assert "dirty.md:1: [hostname]" in out and REAL_LOOKING_HOST not in out and PUBLIC_IP not in out


def test_bad_allowlist_line_is_a_config_error():
    with tempfile.TemporaryDirectory() as d:
        bad = Path(d, "allow.txt")
        bad.write_text("github.com\n", encoding="utf-8")
        with pytest.raises(ls.ConfigError):
            ls.load_allowlist(bad, ls.Config())


def test_staged_mode_scans_the_staged_blob_not_the_working_tree(capsys, monkeypatch):
    monkeypatch.delenv(ls.DENYLIST_ENV, raising=False)
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(["git", "init", "-q", d], check=True)
        f = Path(d, "notes.md")
        f.write_text(f"owner {REAL_LOOKING_EMAIL}\n", encoding="utf-8")
        subprocess.run(["git", "-C", d, "add", "notes.md"], check=True)
        f.write_text("owner analyst@example.com\n", encoding="utf-8")     # fixed, NOT staged
        assert ls.main(["--staged", "--repo", d]) == 1                    # staged copy leaks
        subprocess.run(["git", "-C", d, "add", "notes.md"], check=True)
        assert ls.main(["--staged", "--repo", d]) == 0
    assert "notes.md:1: [email]" in capsys.readouterr().out


def test_since_mode_scans_only_files_changed_in_the_pushed_range(capsys, monkeypatch):
    monkeypatch.delenv(ls.DENYLIST_ENV, raising=False)
    with tempfile.TemporaryDirectory() as d:
        g = ["git", "-C", d, "-c", "user.name=lab", "-c", "user.email=lab@example.com"]
        subprocess.run(["git", "init", "-q", d], check=True)
        Path(d, "old.md").write_text(f"legacy {PUBLIC_IP}\n", encoding="utf-8")
        subprocess.run(g + ["add", "."], check=True)
        subprocess.run(g + ["commit", "-q", "-m", "base"], check=True)
        base = subprocess.run(g + ["rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.strip()
        Path(d, "new.md").write_text("host api.example.com\n", encoding="utf-8")
        subprocess.run(g + ["add", "."], check=True)
        subprocess.run(g + ["commit", "-q", "-m", "clean change"], check=True)
        assert ls.main(["--since", base, "--repo", d]) == 0      # old finding is not in range
        Path(d, "new.md").write_text(f"host {REAL_LOOKING_HOST}\n", encoding="utf-8")
        subprocess.run(g + ["commit", "-q", "-am", "leaky change"], check=True)
        assert ls.main(["--since", base, "--repo", d]) == 1
    assert "new.md:1: [hostname]" in capsys.readouterr().out


def test_shipped_allowlist_never_allows_reserved_or_example_names():
    cfg = shipped_cfg()
    assert not any("example" in d for d in cfg.allow_domains | cfg.allow_hosts)
    assert os.path.basename(str(ls.DEFAULT_ALLOWLIST)) == "leak_scan_allowlist.txt"
