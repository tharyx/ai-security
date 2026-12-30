"""Installer and browser-extension trust checker (A+ Core 2 objectives 1.10 and 2.11).

Two small checks a help desk or SOC analyst does before saying "yes, install it":

* check_install(installer, device)  - does the app meet the system requirements, did the
  file come from a trusted channel, does its hash match the published one, is it signed by
  the expected publisher, and what is the impact on the device and the network?
* score_extension(manifest, source) - how much can a browser extension see and change,
  based on the permissions in its manifest (Manifest V3 style) and where it came from?
* policy_decision(ext_id, ...)       - what an enterprise extension policy does with it
  (block list "*" + allow list + force-install list, the pattern Microsoft Edge and Chrome
  policies use).

Run the demo:

    .venv/Scripts/python cybersecurity-track/01-it-fundamentals/lab/app_trust.py

Standard library only. Every name, host and file in the demo is FAKE.
"""

import hashlib
from dataclasses import dataclass, field

# ------------------------------------------------------------------ installers (1.10)

TRUSTED_CHANNELS = {"software_center", "store", "vendor_site", "image"}
UNTRUSTED_CHANNELS = {"email_attachment", "search_ad", "file_share_unknown", "usb_unknown", "chat_link"}
RANK = {"OK": 0, "REVIEW": 1, "FAILS REQUIREMENTS": 2, "BLOCK": 3}


@dataclass
class Device:
    """The PC the app is going on."""

    os: str = "windows11"
    arch: int = 64                 # 32 or 64
    ram_gb: float = 16
    free_storage_gb: float = 100
    gpu: str = "integrated"        # "integrated" or "dedicated"
    vram_gb: float = 0
    has_hardware_token: bool = False


@dataclass
class Installer:
    """One application package and what its vendor says it needs."""

    name: str
    channel: str                   # see TRUSTED_CHANNELS / UNTRUSTED_CHANNELS
    file_bytes: bytes              # the downloaded file (fake bytes in the demo)
    published_sha256: str = ""     # the hash on the vendor's download page ("" = none published)
    signed: bool = False
    signer: str = ""
    expected_signer: str = ""
    arch: int = 64                 # 32-bit apps run on 64-bit Windows; 64-bit apps never run on a 32-bit OS
    supported_os: tuple = ("windows11",)
    min_ram_gb: float = 4
    min_storage_gb: float = 1
    needs_dedicated_gpu: bool = False
    min_vram_gb: float = 0
    needs_hardware_token: bool = False
    needs_admin: bool = False
    size_mb: float = 100


@dataclass
class InstallReport:
    name: str
    verdict: str
    findings: list = field(default_factory=list)   # (verdict level, text)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def check_install(inst: Installer, dev: Device, devices: int = 1,
                  network_budget_gb: float = 50.0) -> InstallReport:
    """Return the worst verdict found and every finding, most serious first."""
    found = []

    # 1. Trust: where it came from, hash, signature.
    if inst.channel in UNTRUSTED_CHANNELS:
        found.append(("BLOCK", f"untrusted source '{inst.channel}': get it from the vendor or the software store"))
    elif inst.channel not in TRUSTED_CHANNELS:
        found.append(("REVIEW", f"unknown source '{inst.channel}'"))
    actual = sha256_hex(inst.file_bytes)
    if inst.published_sha256:
        if actual != inst.published_sha256.lower():
            found.append(("BLOCK", "SHA-256 does not match the published hash: the file was changed or is not the vendor's"))
    else:
        found.append(("REVIEW", "no published hash to compare with: rely on the signature and the source"))
    if not inst.signed:
        found.append(("BLOCK" if inst.channel not in TRUSTED_CHANNELS else "REVIEW", "installer is not code-signed"))
    elif inst.expected_signer and inst.signer != inst.expected_signer:
        found.append(("BLOCK", f"signed by '{inst.signer}', expected '{inst.expected_signer}'"))

    # 2. System requirements.
    if inst.arch == 64 and dev.arch == 32:
        found.append(("FAILS REQUIREMENTS", "64-bit application on a 32-bit OS: it will not run"))
    if dev.os not in inst.supported_os:
        found.append(("FAILS REQUIREMENTS", f"OS '{dev.os}' is not in the supported list {list(inst.supported_os)}"))
    if dev.ram_gb < inst.min_ram_gb:
        found.append(("FAILS REQUIREMENTS", f"needs {inst.min_ram_gb:g} GB RAM, device has {dev.ram_gb:g} GB"))
    if dev.free_storage_gb < inst.min_storage_gb:
        found.append(("FAILS REQUIREMENTS", f"needs {inst.min_storage_gb:g} GB free, device has {dev.free_storage_gb:g} GB"))
    if inst.needs_dedicated_gpu and dev.gpu != "dedicated":
        found.append(("FAILS REQUIREMENTS", "needs a dedicated graphics card, device has integrated graphics"))
    if dev.vram_gb < inst.min_vram_gb:
        found.append(("FAILS REQUIREMENTS", f"needs {inst.min_vram_gb:g} GB VRAM, device has {dev.vram_gb:g} GB"))
    if inst.needs_hardware_token and not dev.has_hardware_token:
        found.append(("FAILS REQUIREMENTS", "needs an external hardware token (licence dongle or security key)"))

    # 3. Impact on the device, the network and the business.
    if inst.needs_admin:
        found.append(("REVIEW", "installer needs admin rights: install through the software store or an admin, never by giving the user local admin"))
    total_gb = inst.size_mb * devices / 1024
    if total_gb > network_budget_gb:
        found.append(("REVIEW", f"{total_gb:.0f} GB across {devices} devices: stage it (distribution point, peer caching, off-hours rings)"))

    found.sort(key=lambda f: -RANK[f[0]])
    verdict = found[0][0] if found else "OK"
    return InstallReport(inst.name, verdict, found)


# ------------------------------------------------------------------ extensions (2.11)

# Rough weights for how much a permission lets an extension see or change. Ours, for teaching.
PERMISSION_WEIGHTS = {
    "debugger": 40,          # full control of pages through the debugging protocol
    "nativeMessaging": 30,   # talks to a program installed on the PC: a way out of the browser sandbox
    "proxy": 30,             # can send all your traffic through a server of its choice
    "management": 25,        # can turn other extensions (for example a security one) off
    "cookies": 15,           # session cookies = signed-in sessions
    "webRequest": 15,        # sees every request the browser makes (with host access)
    "clipboardRead": 15,     # reads what you copy (passwords, MFA codes)
    "history": 10,
    "tabs": 10,              # URLs and titles of every tab
    "scripting": 10,         # injects code into pages (with host access)
    "privacy": 10,           # changes privacy settings
    "downloads": 5,
    "declarativeNetRequest": 5,
    "storage": 0, "alarms": 0, "activeTab": 0, "contextMenus": 0, "notifications": 0,
}
BROAD_HOSTS = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*"}
SOURCE_POINTS = {"store": 0, "enterprise": 0, "sideloaded": 25, "unknown": 15}


@dataclass
class ExtensionRisk:
    name: str
    score: int
    level: str
    reasons: list = field(default_factory=list)


def _level(score: int) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


def score_extension(manifest: dict, source: str = "store") -> ExtensionRisk:
    """Score a Manifest V3-style dict: permissions, host_permissions, content_scripts, update_url."""
    if source not in SOURCE_POINTS:
        raise ValueError(f"unknown source {source!r}; use one of {sorted(SOURCE_POINTS)}")
    perms = list(manifest.get("permissions", [])) + list(manifest.get("optional_permissions", []))
    hosts = list(manifest.get("host_permissions", [])) + list(manifest.get("optional_host_permissions", []))
    scripts = [m for cs in manifest.get("content_scripts", []) for m in cs.get("matches", [])]
    broad = any(h in BROAD_HOSTS for h in hosts)
    broad_scripts = any(m in BROAD_HOSTS for m in scripts)

    score, reasons = 0, []
    for p in perms:
        w = PERMISSION_WEIGHTS.get(p, 5)          # an unknown permission is not free
        if w:
            score += w
            reasons.append(f"+{w} permission '{p}'")
    if broad:
        score += 30
        reasons.append("+30 host access to every site (read and change data on all websites)")
    if broad_scripts:
        score += 20
        reasons.append("+20 content script runs on every page")
    if (broad or broad_scripts) and "cookies" in perms:
        score += 15
        reasons.append("+15 cookies + every site = can copy signed-in sessions (session hijack)")
    if (broad or broad_scripts) and "webRequest" in perms:
        score += 10
        reasons.append("+10 webRequest + every site = sees every request, including form posts")
    update_url = manifest.get("update_url", "")
    if update_url and source != "enterprise":
        score += 15
        reasons.append(f"+15 updates from its own server ({update_url}), not the store")
    if SOURCE_POINTS[source]:
        score += SOURCE_POINTS[source]
        reasons.append(f"+{SOURCE_POINTS[source]} source '{source}' (not reviewed by a store or by IT)")
    return ExtensionRisk(manifest.get("name", "?"), score, _level(score), reasons)


def policy_decision(ext_id: str, blocklist=(), allowlist=(), forcelist=()) -> str:
    """The usual enterprise pattern: force list installs, allow list exempts from the block list,
    and a block list of "*" blocks everything that is not allowed."""
    if ext_id in forcelist:
        return "force-installed"
    if ext_id in allowlist:
        return "allowed"
    if "*" in blocklist or ext_id in blocklist:
        return "blocked"
    return "allowed (no policy: the user decides)"


# ------------------------------------------------------------------ demo (all fake)

def _demo_installers():
    good = b"FAKE vendor build of NoteTaker 5.2 for the lab"
    tampered = b"FAKE NoteTaker 5.2 with an extra payload appended"
    dev = Device()
    old_pc = Device(arch=32, ram_gb=4, os="windows10")
    return dev, old_pc, [
        Installer("NoteTaker 5.2 (software center)", "software_center", good, sha256_hex(good), True,
                  "Example Software Ltd", "Example Software Ltd", size_mb=180),
        Installer("NoteTaker 5.2 (search ad)", "search_ad", tampered, sha256_hex(good), True,
                  "Fast Downloads Example", "Example Software Ltd", size_mb=180),
        Installer("CAD Viewer 3 (vendor site)", "vendor_site", good, "", True, "Example CAD Inc",
                  "Example CAD Inc", needs_dedicated_gpu=True, min_vram_gb=4, min_ram_gb=16,
                  needs_admin=True, size_mb=2400),
    ]


DEMO_EXTENSIONS = [
    ({"name": "Dark Mode Lite", "manifest_version": 3, "permissions": ["storage", "activeTab"]},
     "store", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
    ({"name": "PDF Helper Pro", "manifest_version": 3,
      "permissions": ["cookies", "webRequest", "tabs", "nativeMessaging", "clipboardRead"],
      "host_permissions": ["<all_urls>"],
      "content_scripts": [{"matches": ["<all_urls>"], "js": ["inject.js"]}],
      "update_url": "https://updates.pdfhelper.example/crx"},
     "sideloaded", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
    ({"name": "Company Password Manager", "manifest_version": 3,
      "permissions": ["storage", "scripting", "clipboardRead", "tabs"],
      "host_permissions": ["<all_urls>"]},
     "enterprise", "cccccccccccccccccccccccccccccccc"),
]


def main() -> None:
    print("=== (d1) Installers: requirements, source, hash, signature, impact ===")
    dev, old_pc, installers = _demo_installers()
    for inst in installers:
        rep = check_install(inst, dev, devices=1)
        print(f"{rep.name}: {rep.verdict}")
        for level, text in rep.findings:
            print(f"   [{level}] {text}")
    rep = check_install(installers[0], old_pc)
    print(f"{installers[0].name} on an old 32-bit Windows 10 PC: {rep.verdict}")
    for level, text in rep.findings:
        print(f"   [{level}] {text}")
    rep = check_install(installers[2], Device(gpu="dedicated", vram_gb=8, ram_gb=32), devices=400)
    print(f"CAD Viewer 3 to 400 engineering PCs: {rep.verdict}")
    for level, text in rep.findings:
        print(f"   [{level}] {text}")
    print()
    print("=== (d2) Browser extensions: permission risk and policy ===")
    allow = {"cccccccccccccccccccccccccccccccc", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
    force = {"cccccccccccccccccccccccccccccccc"}
    for manifest, source, ext_id in DEMO_EXTENSIONS:
        r = score_extension(manifest, source)
        print(f"{r.name:<26} {source:<10} score {r.score:>3}  {r.level:<8} "
              f"policy: {policy_decision(ext_id, ['*'], allow, force)}")
        for reason in r.reasons:
            print(f"   {reason}")


if __name__ == "__main__":
    main()
