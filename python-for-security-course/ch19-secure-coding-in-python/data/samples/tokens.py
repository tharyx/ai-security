"""INERT TEACHING SAMPLE for bandit-lite. Never import or run this file.

Weak randomness, weak hashing, temp-file races and assert-based checks.
"""
import hashlib
import random
import string
import tempfile


def reset_token():
    return "".join(random.choice(string.ascii_letters) for _ in range(32))


def fingerprint(password):
    return hashlib.md5(password.encode()).hexdigest()


def scratch_file():
    return tempfile.mktemp(suffix=".tmp")


def delete_user(actor, user, store):
    assert actor.is_admin, "admins only"
    store.delete(user)


def legacy_checksum(data):
    return hashlib.sha1(data).hexdigest()  # nosec PYS009 - non-security checksum, reviewed
