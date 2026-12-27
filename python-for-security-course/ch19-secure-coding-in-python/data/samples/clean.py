"""INERT TEACHING SAMPLE for bandit-lite. Never import or run this file.

The secure versions of the same jobs. bandit-lite should report nothing here.
"""
import hashlib
import json
import os
import secrets
import subprocess
import tempfile

PASSWORD_ENV = "APP_DB_PASSWORD"


def ping(host):
    return subprocess.run(["ping", "-c", "1", host], capture_output=True, timeout=10)


def load_session(blob):
    return json.loads(blob)


def reset_token():
    return secrets.token_urlsafe(32)


def fingerprint(data):
    return hashlib.sha256(data).hexdigest()


def scratch_file():
    fd, path = tempfile.mkstemp(suffix=".tmp")
    os.close(fd)
    return path


def connect(db):
    return db.connect(user="app", password=os.environ[PASSWORD_ENV])


def delete_user(actor, user, store):
    if not actor.is_admin:
        raise PermissionError("admins only")
    store.delete(user)
