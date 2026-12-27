"""INERT TEACHING SAMPLE for bandit-lite. Never import or run this file.

A tiny "web app" with typical mistakes. All values are FAKE.
"""
import os
import subprocess

DEBUG = True
SECRET_KEY = "FAKE-flask-secret-not-real"
ADMIN_EMAIL = "admin@example.com"


def ping(host):
    return subprocess.run("ping -c 1 " + host, shell=True, capture_output=True)


def disk_usage(folder):
    return os.system("du -sh " + folder)


def fetch_status(session, url):
    return session.get(url, verify=False, timeout=5)


def connect(db):
    return db.connect(user="app", password="FAKE-db-pass-123")


def start(app):
    app.run(host="127.0.0.1", debug=True)
