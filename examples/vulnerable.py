"""Small account service used to try out the vulnerability harness."""
import hashlib
import os
import pickle
import subprocess

import requests
from flask import redirect

DB_PASSWORD = "admin123!"
UPLOAD_DIR = "/srv/uploads"


def get_user(conn, name):
    query = f"SELECT id, email FROM users WHERE name = '{name}'"
    return conn.execute(query).fetchall()


def get_user_by_id(conn, user_id):
    return conn.execute("SELECT id, email FROM users WHERE id = ?", (user_id,)).fetchone()


def ping(host):
    return os.system("ping -c 1 " + host)


def ping_checked(host):
    if not host.replace(".", "").replace("-", "").isalnum():
        raise ValueError("bad host")
    return subprocess.run(["ping", "-c", "1", host], capture_output=True, check=False)


def read_upload(filename):
    with open(os.path.join(UPLOAD_DIR, filename)) as f:
        return f.read()


def read_upload_checked(filename):
    path = os.path.realpath(os.path.join(UPLOAD_DIR, filename))
    if not path.startswith(UPLOAD_DIR + os.sep):
        raise PermissionError("outside upload dir")
    with open(path) as f:
        return f.read()


def load_session(blob):
    return pickle.loads(blob)


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def fetch_avatar(url):
    return requests.get(url, timeout=5).content


def render_greeting(name):
    return "<h1>Welcome back, " + name + "!</h1>"


def after_login(next_url):
    return redirect(next_url)


def total_price(items):
    return sum(i["price"] * i["qty"] for i in items)
