"""Tests for chapter 17: cryptography done right.

They run against solutions/ by default. Point them at your own work:

    $env:PYSEC_ANSWERS = "exercises"
    python -m pytest python-for-security-course/ch17-cryptography-done-right -k ex04
    Remove-Item Env:PYSEC_ANSWERS

Every key and secret is generated at runtime. No secret-shaped literals.
"""

import base64
import copy
import hashlib
import hmac
import importlib.util
import json
import os
import tempfile
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
FAST_N = 2 ** 12          # small scrypt cost so the tests stay fast; real code uses the module default


def answers_dir() -> Path:
    raw = os.environ.get("PYSEC_ANSWERS", "solutions"); p = Path(raw)
    return p if p.is_absolute() else HERE / raw


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"pysec_{HERE.name}_{name}", answers_dir() / f"{name}.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod


def test_ch17_every_starter_imports():
    names = sorted(p.stem for p in (HERE / "exercises").glob("ex*.py"))
    assert names == ["ex01_hash_files", "ex02_webhook_hmac", "ex03_password_storage", "ex04_jwt_verify",
                     "ex05_signed_audit_log"]
    for name in names:
        spec = importlib.util.spec_from_file_location(f"pysec_ch17_starter_{name}", HERE / "exercises" / f"{name}.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)


# ---------------------------------------------------------------- ex01

def test_ex01_chunked_hash_matches_one_shot():
    m = load("ex01_hash_files")
    data = os.urandom(200_003)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "blob.bin"
        path.write_bytes(data)
        expected = hashlib.sha256(data).hexdigest()
        assert m.sha256_bytes(data) == expected
        for size in (1, 4096, 65536, 10**7):
            assert m.sha256_file(path, chunk_size=size) == expected
        with pytest.raises(ValueError):
            m.sha256_file(path, chunk_size=0)


def test_ex01_verify_file():
    m = load("ex01_hash_files")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "release.zip"
        path.write_bytes(b"FAKE release bytes\n")
        good = hashlib.sha256(b"FAKE release bytes\n").hexdigest()
        assert m.verify_file(path, "  " + good.upper() + "\n")
        assert not m.verify_file(path, hashlib.sha256(b"other").hexdigest())
        for bad in ("abc", good[:-1] + "z", "", hashlib.md5(b"x").hexdigest()):
            with pytest.raises(ValueError):
                m.verify_file(path, bad)


def test_ex01_manifest_diff():
    m = load("ex01_hash_files")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "sub").mkdir()
        (root / "a.txt").write_bytes(b"a\n")
        (root / "sub" / "b.txt").write_bytes(b"b\n")
        (root / "gone.txt").write_bytes(b"x\n")
        old = m.build_manifest(root)
        assert list(old) == ["a.txt", "gone.txt", "sub/b.txt"]
        (root / "sub" / "b.txt").write_bytes(b"B\n")
        (root / "gone.txt").unlink()
        (root / "new.txt").write_bytes(b"n\n")
        assert m.diff_manifest(old, m.build_manifest(root)) == {"added": ["new.txt"], "removed": ["gone.txt"], "changed": ["sub/b.txt"]}
        assert m.diff_manifest(old, old) == {"added": [], "removed": [], "changed": []}


def test_ex01_weak_algorithms():
    m = load("ex01_hash_files")
    assert all(m.is_weak_for_security(a) for a in ["md5", "MD5", "sha1", "SHA-1", "sha_1"])
    assert not any(m.is_weak_for_security(a) for a in ["sha256", "SHA-256", "sha3_256", "blake2b"])


# ---------------------------------------------------------------- ex02

T0 = 1767225600   # 2026-01-01T00:00:00Z


def test_ex02_sign_format_and_known_value():
    m = load("ex02_webhook_hmac")
    secret = b"k" * 32
    header = m.sign(secret, b"{}", T0)
    expected = hmac.new(secret, f"{T0}.".encode() + b"{}", hashlib.sha256).hexdigest()
    assert header == f"t={T0},v1={expected}"
    assert m.parse_header(f"t={T0},v1=aa,v1=bb") == (T0, ["aa", "bb"])
    for bad in ["", "v1=aa", f"t={T0}", "t=abc,v1=aa", "nonsense"]:
        with pytest.raises(ValueError):
            m.parse_header(bad)


def test_ex02_verify_reasons():
    m = load("ex02_webhook_hmac")
    secret = os.urandom(32)
    body = b'{"event":"fake"}'
    header = m.sign(secret, body, T0)
    assert m.verify(secret, body, header, now=T0 + 10) == (True, "ok")
    assert m.verify(secret, body + b" ", header, now=T0 + 10) == (False, "bad-signature")
    assert m.verify(os.urandom(32), body, header, now=T0 + 10) == (False, "bad-signature")
    assert m.verify(secret, body, header, now=T0 + 301) == (False, "stale")
    assert m.verify(secret, body, header, now=T0 - 301) == (False, "future")
    assert m.verify(secret, body, "garbage", now=T0) == (False, "malformed")
    forged_time = header.replace(f"t={T0}", f"t={T0 + 1000}")          # "refresh" an old message
    assert m.verify(secret, body, forged_time, now=T0 + 1000) == (False, "bad-signature")


def test_ex02_replay_and_rotation():
    m = load("ex02_webhook_hmac")
    old, new = os.urandom(32), os.urandom(32)
    body = b"payload"
    seen: set = set()
    header = m.sign(new, body, T0)
    assert m.verify([old, new], body, header, now=T0, seen=seen) == (True, "ok")
    assert m.verify([old, new], body, header, now=T0 + 5, seen=seen) == (False, "replay")
    assert m.verify(new, body, "t=1,v1=00", now=1, seen=seen) == (False, "bad-signature")
    assert len(seen) == 1                                                 # junk did not fill the set
    two = f"t={T0},v1={'0' * 64},v1=" + m.sign(old, body, T0).split("v1=")[1]
    assert m.verify(old, body, two, now=T0) == (True, "ok")


# ---------------------------------------------------------------- ex03

def test_ex03_hash_format_and_salt():
    m = load("ex03_password_storage")
    a = m.hash_password("correct horse battery staple", n=FAST_N)
    b = m.hash_password("correct horse battery staple", n=FAST_N)
    assert a != b                                                         # random salt
    parts = a.split("$")
    assert parts[:4] == ["scrypt", str(FAST_N), "8", "1"] and len(base64.b64decode(parts[4])) == 16
    fixed = m.hash_password("pw-x", n=FAST_N, salt=b"s" * 16)
    assert fixed == m.hash_password("pw-x", n=FAST_N, salt=b"s" * 16)
    with pytest.raises(ValueError):
        m.hash_password("", n=FAST_N)


def test_ex03_verify_all_schemes():
    m = load("ex03_password_storage")
    pw = "Fake-Passw0rd-" + "x" * 4
    assert m.verify_password(pw, m.hash_password(pw, n=FAST_N))
    assert not m.verify_password(pw + "!", m.hash_password(pw, n=FAST_N))
    salt = os.urandom(16)
    pb = "pbkdf2_sha256$1000$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(
        hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 1000, dklen=32)).decode()
    assert m.verify_password(pw, pb) and not m.verify_password("nope", pb)
    legacy = "sha1$" + hashlib.sha1(pw.encode()).hexdigest()
    assert m.verify_password(pw, legacy) and not m.verify_password("nope", legacy)
    assert m.verify_password(pw, "scrypt$broken") is False
    with pytest.raises(ValueError):
        m.verify_password(pw, "md5$" + hashlib.md5(pw.encode()).hexdigest())


def test_ex03_needs_rehash():
    m = load("ex03_password_storage")
    assert m.needs_rehash("sha1$" + "0" * 40)
    assert m.needs_rehash("pbkdf2_sha256$600000$AAAA$AAAA")
    weak = m.hash_password("pw", n=FAST_N)
    assert m.needs_rehash(weak) and not m.needs_rehash(weak, n=FAST_N)


def test_ex03_login_upgrades_on_success_only():
    m = load("ex03_password_storage")
    pw = "Winter" + "2024!"
    legacy = "sha1$" + hashlib.sha1(pw.encode()).hexdigest()
    db = {"fake-asha": legacy}
    assert not m.login(db, "fake-asha", "wrong", n=FAST_N) and db["fake-asha"] == legacy
    assert m.login(db, "fake-asha", pw, n=FAST_N)
    assert db["fake-asha"].startswith(f"scrypt${FAST_N}$") and not m.needs_rehash(db["fake-asha"], n=FAST_N)
    upgraded = db["fake-asha"]
    assert m.login(db, "fake-asha", pw, n=FAST_N) and db["fake-asha"] == upgraded   # no needless rehash
    assert m.login(db, "nobody", pw, n=FAST_N) is False


# ---------------------------------------------------------------- ex04

NOW = 1767225600
CLAIMS = {"sub": "fake-user-7", "aud": "fake-api", "iss": "https://login.example.com", "exp": NOW + 3600, "role": "user"}


def _parts(token):
    return token.split(".")


def test_ex04_base64url():
    m = load("ex04_jwt_verify")
    for raw in [b"", b"f", b"fo", b"foo", b"\xfb\xff\xfe", os.urandom(33)]:
        enc = m.b64url_encode(raw)
        assert "=" not in enc and "+" not in enc and "/" not in enc
        assert m.b64url_decode(enc) == raw
    with pytest.raises(ValueError):
        m.b64url_decode("ab$d")


def test_ex04_round_trip_and_interop():
    m = load("ex04_jwt_verify")
    key = os.urandom(32)
    tok = m.encode_hs256(CLAIMS, key)
    h64, p64, s64 = _parts(tok)
    assert json.loads(m.b64url_decode(h64)) == {"alg": "HS256", "typ": "JWT"}
    assert m.b64url_decode(s64) == hmac.new(key, f"{h64}.{p64}".encode(), hashlib.sha256).digest()
    assert m.verify_hs256(tok, key, audience="fake-api", issuer="https://login.example.com", now=NOW) == CLAIMS
    with pytest.raises(ValueError):
        m.encode_hs256(CLAIMS, b"short-key")


def test_ex04_rejects_alg_none_and_other_algs():
    m = load("ex04_jwt_verify")
    key = os.urandom(32)
    with pytest.raises(m.JWTError) as e1:
        m.verify_hs256(m.attacker_alg_none_token({**CLAIMS, "role": "admin"}), key, audience="fake-api", now=NOW)
    assert e1.value.reason == "alg-not-allowed"
    good = m.encode_hs256(CLAIMS, key)
    for alg in ["RS256", "HS512", "None", "NONE"]:
        hdr = m.b64url_encode(json.dumps({"alg": alg, "typ": "JWT"}).encode())
        forged = hdr + "." + _parts(good)[1] + "." + _parts(good)[2]
        with pytest.raises(m.JWTError) as e:
            m.verify_hs256(forged, key, audience="fake-api", now=NOW)
        assert e.value.reason == "alg-not-allowed"


def test_ex04_rejects_tampering_and_malformed():
    m = load("ex04_jwt_verify")
    key = os.urandom(32)
    h64, p64, s64 = _parts(m.encode_hs256(CLAIMS, key))
    admin = m.b64url_encode(json.dumps({**CLAIMS, "role": "admin"}).encode())
    cases = {f"{h64}.{admin}.{s64}": "bad-signature", f"{h64}.{p64}.": "bad-signature",
             f"{h64}.{p64}": "malformed", "x.y.z": "malformed", f"{h64}.{p64}.{s64}.extra": "malformed"}
    for token, reason in cases.items():
        with pytest.raises(m.JWTError) as e:
            m.verify_hs256(token, key, audience="fake-api", now=NOW)
        assert e.value.reason == reason, token
    with pytest.raises(m.JWTError) as e:
        m.verify_hs256(m.encode_hs256(CLAIMS, os.urandom(32)), key, audience="fake-api", now=NOW)
    assert e.value.reason == "bad-signature"


def test_ex04_claims_checks():
    m = load("ex04_jwt_verify")
    key = os.urandom(32)

    def reason(claims, **kw):
        with pytest.raises(m.JWTError) as e:
            m.verify_hs256(m.encode_hs256(claims, key), key, **{"audience": "fake-api", "now": NOW, **kw})
        return e.value.reason

    assert reason({**CLAIMS, "exp": NOW - 1}) == "expired"
    assert m.verify_hs256(m.encode_hs256({**CLAIMS, "exp": NOW - 30}, key), key, audience="fake-api", now=NOW, leeway=60)
    assert reason({k: v for k, v in CLAIMS.items() if k != "exp"}) == "missing-exp"
    assert reason({**CLAIMS, "nbf": NOW + 600}) == "not-yet-valid"
    assert reason(CLAIMS, audience="other-api") == "wrong-audience"
    assert reason({**CLAIMS, "aud": None}) == "wrong-audience"
    assert m.verify_hs256(m.encode_hs256({**CLAIMS, "aud": ["x", "fake-api"]}, key), key, audience="fake-api", now=NOW)
    assert reason(CLAIMS, issuer="https://evil.example.com") == "wrong-issuer"


# ---------------------------------------------------------------- ex05 mini-project

def _log(m, key):
    log = m.SignedAuditLog(key)
    log.append("fake-dba-jdoe", "GRANT", "GRANT SELECT ON APP_OWNER.ORDERS TO REPORTING", "2026-12-01T09:00:00Z")
    log.append("fake-dba-jdoe", "ALTER USER", "ALTER USER SCOTT ACCOUNT LOCK", "2026-12-01T09:05:00Z")
    log.append("fake-svc", "LOGIN", "from 198.51.100.7", "2026-12-01T10:00:00Z")
    log.append("fake-attacker", "GRANT", "GRANT DBA TO RPT_USER", "2026-12-01T23:59:00Z")
    return log


def test_ex05_entries_are_chained_and_signed():
    m = load("ex05_signed_audit_log")
    key = os.urandom(32)
    log = _log(m, key)
    e = log.entries
    assert [x["seq"] for x in e] == [0, 1, 2, 3] and e[0]["prev"] == m.GENESIS
    assert all(e[i]["prev"] == e[i - 1]["hash"] for i in range(1, 4))
    assert e[1]["hash"] == hashlib.sha256(m.canonical({k: e[1][k] for k in m.BODY_FIELDS})).hexdigest()
    assert e[1]["mac"] == hmac.new(key, e[1]["hash"].encode(), hashlib.sha256).hexdigest()
    assert log.head() == {"seq": 3, "hash": e[3]["hash"]}
    assert m.SignedAuditLog(key).head() == {"seq": -1, "hash": m.GENESIS}
    assert m.verify_log(e, key, log.head()) == []
    with pytest.raises(ValueError):
        m.SignedAuditLog(b"short")


def test_ex05_detects_edits():
    m = load("ex05_signed_audit_log")
    key = os.urandom(32)
    log = _log(m, key)
    edited = copy.deepcopy(log.entries)
    edited[3]["detail"] = "GRANT SELECT ON APP_OWNER.ORDERS_V TO REPORTING"
    assert m.verify_log(edited, key) == ["entry 3: content changed"]
    smart = copy.deepcopy(log.entries)                     # edit AND recompute the hash, but no key
    smart[1]["detail"] = "nothing to see"
    smart[1]["hash"] = m.entry_hash(smart[1])
    assert m.verify_log(smart, key) == ["entry 1: bad mac", "entry 2: chain broken"]


def test_ex05_detects_delete_reorder_and_truncation():
    m = load("ex05_signed_audit_log")
    key = os.urandom(32)
    log = _log(m, key)
    anchor = log.head()
    deleted = [e for e in log.entries if e["seq"] != 1]
    assert m.verify_log(deleted, key) == ["entry 1: sequence gap or reorder", "entry 1: chain broken",
                                          "entry 2: sequence gap or reorder"]
    swapped = [log.entries[0], log.entries[2], log.entries[1], log.entries[3]]
    probs = m.verify_log(swapped, key)
    assert "entry 1: chain broken" in probs and "entry 1: sequence gap or reorder" in probs
    assert m.verify_log(log.entries[:3], key) == []                             # truncation is invisible...
    assert m.verify_log(log.entries[:3], key, anchor) == ["anchor: log truncated or rewritten"]  # ...without an anchor


def test_ex05_key_matters_and_anchor_catches_a_key_thief():
    m = load("ex05_signed_audit_log")
    key = os.urandom(32)
    log = _log(m, key)
    anchor = log.head()
    assert m.verify_log(log.entries, os.urandom(32)) == [f"entry {i}: bad mac" for i in range(4)]
    thief = m.SignedAuditLog(key)                         # attacker who stole the key rewrites history
    for e in log.entries[:3]:
        thief.append(e["actor"], e["action"], e["detail"], e["ts"])
    thief.append("fake-attacker", "GRANT", "GRANT SELECT ON APP_OWNER.ORDERS_V TO REPORTING", "2026-12-01T23:59:00Z")
    assert m.verify_log(thief.entries, key) == []
    assert m.verify_log(thief.entries, key, anchor) == ["anchor: log truncated or rewritten"]
    assert m.verify_log([{"seq": 0}], key) == ["entry 0: malformed"]


def test_ex05_jsonl_round_trip():
    m = load("ex05_signed_audit_log")
    key = os.urandom(32)
    log = _log(m, key)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "audit.jsonl"
        log.save_jsonl(path)
        assert path.read_bytes().count(b"\n") == 4 and b"\r\n" not in path.read_bytes()
        again = m.SignedAuditLog.load_jsonl(path, key)
        assert again.entries == log.entries and m.verify_log(again.entries, key, log.head()) == []
        text = path.read_text(encoding="utf-8").replace("SCOTT", "SC0TT")
        path.write_text(text, encoding="utf-8", newline="\n")
        assert m.verify_log(m.SignedAuditLog.load_jsonl(path, key).entries, key) == ["entry 1: content changed"]
