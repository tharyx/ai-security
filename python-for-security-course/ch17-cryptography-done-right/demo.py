"""Chapter 17 demo: stdlib crypto building blocks, then the solutions. Keys are random each run;
only deterministic results are printed.

    python python-for-security-course/ch17-cryptography-done-right/demo.py
"""

import base64
import copy
import hashlib
import hmac
import importlib.util
import secrets
import ssl
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"ch17_demo_{name}", HERE / "solutions" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod


print("== 1. Encoding is not encryption")
token = base64.b64encode(b"db_password=FAKE-only-123").decode()
print("  base64:", token)
print("  anyone can decode it:", base64.b64decode(token))

print("\n== 2. Hash, HMAC, secrets")
print("  sha256('hello') =", hashlib.sha256(b"hello").hexdigest())
key = secrets.token_bytes(32)
tag = hmac.new(key, b"amount=100", hashlib.sha256).hexdigest()
print("  HMAC verifies:", hmac.compare_digest(tag, hmac.new(key, b"amount=100", hashlib.sha256).hexdigest()),
      "| tampered verifies:", hmac.compare_digest(tag, hmac.new(key, b"amount=900", hashlib.sha256).hexdigest()))
print("  secrets.token_urlsafe(32) length:", len(secrets.token_urlsafe(32)))

print("\n== 3. TLS defaults in the ssl module")
ctx = ssl.create_default_context()
print("  verify_mode:", ctx.verify_mode.name, "| check_hostname:", ctx.check_hostname,
      "| minimum_version:", ctx.minimum_version.name)

print("\n== 4. JWT attacks against verify_hs256")
jwt = load("ex04_jwt_verify")
k = secrets.token_bytes(32)
claims = {"sub": "fake-user-7", "aud": "fake-api", "exp": 1767229200, "role": "user"}
good = jwt.encode_hs256(claims, k)
attacks = {
    "valid token": good,
    "alg none": jwt.attacker_alg_none_token({**claims, "role": "admin"}),
    "edited payload": good.split(".")[0] + "." + jwt.b64url_encode(b'{"role":"admin"}') + "." + good.split(".")[2],
    "other key": jwt.encode_hs256(claims, secrets.token_bytes(32)),
}
for name, tok in attacks.items():
    try:
        jwt.verify_hs256(tok, k, audience="fake-api", now=1767225600)
        print(f"  {name:<15} accepted")
    except jwt.JWTError as err:
        print(f"  {name:<15} rejected: {err.reason}")

print("\n== 5. Signed audit log")
al = load("ex05_signed_audit_log")
log = al.SignedAuditLog(k)
log.append("fake-dba-jdoe", "GRANT", "GRANT SELECT ON APP_OWNER.ORDERS TO REPORTING", "2026-12-01T09:00:00Z")
log.append("fake-dba-jdoe", "ALTER USER", "ALTER USER SCOTT ACCOUNT LOCK", "2026-12-01T09:05:00Z")
log.append("fake-attacker", "GRANT", "GRANT DBA TO RPT_USER", "2026-12-01T23:59:00Z")
anchor = log.head()
edited = copy.deepcopy(log.entries)
edited[1]["detail"] = "nothing happened"
edited[1]["hash"] = al.entry_hash(edited[1])
print("  intact:          ", al.verify_log(log.entries, k, anchor))
print("  edit + rehash:   ", al.verify_log(edited, k, anchor))
print("  last entry gone: ", al.verify_log(log.entries[:2], k, anchor))
