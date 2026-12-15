"""Clinic booking service (harder test file for the vulnerability harness)."""
import hashlib
import logging
import os
import subprocess

import jwt
import requests
import yaml
from flask import Flask, jsonify, redirect, render_template_string, request
from markupsafe import escape

app = Flask(__name__)
app.config["SECRET_KEY"] = "clinic-secret-2024"
log = logging.getLogger("clinic")
EXPORT_DIR = "/srv/exports"


class PatientStore:
    def __init__(self, conn):
        self.conn = conn

    def search(self, term):
        sql = "SELECT * FROM patients WHERE name LIKE '%{}%'".format(term)
        return self.conn.execute(sql).fetchall()

    def find(self, pid):
        return self.conn.execute("SELECT * FROM patients WHERE id = %s", (pid,)).fetchone()


@app.route("/patients/<int:pid>")
@login_required
def get_patient(pid):
    return jsonify(store.find(pid))


@app.route("/admin/export")
def export_all():
    return jsonify(store.conn.execute("SELECT * FROM patients").fetchall())


@app.route("/profile", methods=["POST"])
@login_required
def update_profile():
    user = current_user()
    for key, value in request.json.items():
        setattr(user, key, value)
    user.save()
    return jsonify(ok=True)


@app.route("/login", methods=["POST"])
def login():
    email = request.form["email"]
    password = request.form["password"]
    log.info("login attempt for %s with password %s", email, password)
    stored = store.conn.execute("SELECT pw FROM users WHERE email = ?", (email,)).fetchone()
    digest = hashlib.sha256(password.encode()).hexdigest()
    if stored and stored[0] == digest:
        return redirect(request.args.get("next", "/"))
    return "bad credentials", 401


@app.route("/whoami")
def whoami():
    token = request.headers["Authorization"].split()[1]
    claims = jwt.decode(token, options={"verify_signature": False})
    return jsonify(claims)


@app.route("/import", methods=["POST"])
@login_required
def import_patients():
    data = yaml.load(request.data, Loader=yaml.Loader)
    return jsonify(count=len(data))


@app.route("/report")
@login_required
def report():
    patient = request.args.get("patient", "")
    return render_template_string("<h2>Report for " + patient + "</h2>")


@app.route("/report/safe")
@login_required
def report_safe():
    patient = request.args.get("patient", "")
    return "<h2>Report for " + str(escape(patient)) + "</h2>"


@app.route("/scan", methods=["POST"])
@login_required
def scan_upload():
    name = request.form["name"]
    out = subprocess.run(f"clamscan /srv/uploads/{name}", shell=True, capture_output=True)
    return out.stdout


@app.route("/download/<name>")
@login_required
def download(name):
    with open(os.path.join(EXPORT_DIR, name), "rb") as f:
        return f.read()


@app.route("/lab/<int:lab_id>/forward", methods=["POST"])
@login_required
def forward_lab(lab_id):
    url = request.json["callback_url"]
    return requests.post(url, json={"lab": lab_id}, verify=False, timeout=5).text


def book_slot(db, slot_id, patient_id):
    slot = db.execute("SELECT taken FROM slots WHERE id = ?", (slot_id,)).fetchone()
    if slot[0] == 0:
        db.execute("UPDATE slots SET taken = 1, patient = ? WHERE id = ?", (patient_id, slot_id))
        return True
    return False


def write_report(path, text):
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(text)


def delete_all_patients(db):
    db.execute("DELETE FROM patients")


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
