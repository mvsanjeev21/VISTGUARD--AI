from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash, jsonify, abort
)

from database import get_connection, initialize_database

import qrcode
import uuid
import os
import secrets
import json
import math
import re
from functools import wraps
from werkzeug.security import check_password_hash


# ==========================================
# APPLICATION CONFIGURATION
# ==========================================

app = Flask(__name__)

app.secret_key = os.environ.get("VISITGUARD_SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("VISITGUARD_COOKIE_SECURE", "").lower() in {"1", "true", "yes"},
    MAX_CONTENT_LENGTH=16 * 1024 * 1024,
    ESP32_API_TOKEN=os.environ.get("VISITGUARD_ESP32_TOKEN"),
)

ADMIN_USERNAME = os.environ.get("VISITGUARD_ADMIN_USERNAME", "admin").strip()
ADMIN_PASSWORD_HASH = os.environ.get("VISITGUARD_ADMIN_PASSWORD_HASH")
ADMIN_PASSWORD = os.environ.get("VISITGUARD_ADMIN_PASSWORD")

if not ADMIN_PASSWORD_HASH and not ADMIN_PASSWORD:
    ADMIN_PASSWORD = secrets.token_urlsafe(16)
    app.logger.warning(
        "No VISITGUARD_ADMIN_PASSWORD configured. "
        "Generated a startup password: %s",
        ADMIN_PASSWORD,
    )

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

QR_FOLDER = os.path.join(BASE_DIR, "static", "qr_codes")

os.makedirs(QR_FOLDER, exist_ok=True)

initialize_database()


def admin_logged_in():
    return "admin" in session


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not admin_logged_in():
            if request.is_json:
                return jsonify({"ok": False, "message": "Please log in again."}), 401
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def generate_csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


@app.context_processor
def inject_csrf_token():
    return {"csrf_token": generate_csrf_token()}


@app.before_request
def csrf_protection():
    if request.method not in {"POST", "PUT", "PATCH", "DELETE"}:
        return None

    if request.path == "/api/hardware/esp32":
        return None

    session_token = session.get("csrf_token")
    supplied_token = request.form.get("_csrf_token") or request.headers.get("X-CSRFToken")

    if not session_token or not supplied_token or not secrets.compare_digest(session_token, supplied_token):
        if request.is_json:
            return jsonify({"ok": False, "message": "Invalid or expired security token."}), 403
        abort(403)


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(self), geolocation=(), microphone=()"
    return response


# ==========================================
# HOME
# ==========================================

@app.route("/")
def home():

    if admin_logged_in():
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))


# ==========================================
# LOGIN
# ==========================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        password_valid = (
            check_password_hash(ADMIN_PASSWORD_HASH, password)
            if ADMIN_PASSWORD_HASH
            else secrets.compare_digest(password, ADMIN_PASSWORD or "")
        )

        if username == ADMIN_USERNAME and password_valid:

            session["admin"] = username
            session["csrf_token"] = secrets.token_urlsafe(32)

            return redirect(url_for("dashboard"))

        flash("Invalid username or password.", "error")

    return render_template("login.html")


# ==========================================
# LOGOUT
# ==========================================

@app.route("/logout", methods=["POST"])
def logout():

    session.clear()

    return redirect(url_for("login"))


# ==========================================
# DASHBOARD
# ==========================================

@app.route("/dashboard")
def dashboard():

    if not admin_logged_in():
        return redirect(url_for("login"))

    connection = get_connection()

    try:

        total_visitors = connection.execute(
            "SELECT COUNT(*) FROM visitors"
        ).fetchone()[0]

        inside_visitors = connection.execute(
            "SELECT COUNT(*) FROM visitors WHERE current_status='INSIDE'"
        ).fetchone()[0]

        outside_visitors = connection.execute(
            "SELECT COUNT(*) FROM visitors WHERE current_status='OUTSIDE'"
        ).fetchone()[0]

        recent_logs = connection.execute("""
            SELECT visitors.name,
                   access_logs.action,
                   access_logs.identification_method,
                   access_logs.timestamp
            FROM access_logs
            JOIN visitors ON visitors.id = access_logs.visitor_id
            ORDER BY access_logs.id DESC
            LIMIT 8
        """).fetchall()

        total_registered_ids = connection.execute("""
            SELECT COUNT(*) FROM authorized_persons
            WHERE is_active = 1
        """).fetchone()[0]

        today_scans = connection.execute("""
            SELECT COUNT(*) FROM scan_events
            WHERE date(scanned_at) = date('now', 'localtime')
        """).fetchone()[0]

    finally:
        connection.close()

    return render_template(
        "dashboard.html",
        total_visitors=total_visitors,
        inside_visitors=inside_visitors,
        outside_visitors=outside_visitors,
        recent_logs=recent_logs,
        total_registered_ids=total_registered_ids,
        today_scans=today_scans
    )


# ==========================================
# VISITOR REGISTRATION
# ==========================================

@app.route("/registration", methods=["GET", "POST"])
def registration():

    if not admin_logged_in():
        return redirect(url_for("login"))

    if request.method == "POST":

        name = request.form.get("name", "").strip()
        mobile = request.form.get("mobile", "").strip()
        purpose = request.form.get("purpose", "").strip()
        host = request.form.get("host", "").strip()

        if not all([name, mobile, purpose, host]):

            flash("Please fill in all visitor details.", "error")

            return redirect(url_for("registration"))

        if not mobile.isdigit() or len(mobile) != 10:

            flash("Enter a valid 10-digit mobile number.", "error")

            return redirect(url_for("registration"))

        credential_id = str(uuid.uuid4())

        connection = get_connection()

        try:

            cursor = connection.execute("""
                INSERT INTO visitors
                (name, mobile, purpose, host, credential_type,
                 credential_id, approval_status, current_status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                name, mobile, purpose, host,
                "QR", credential_id, "Approved", "OUTSIDE"
            ))

            visitor_id = cursor.lastrowid

            connection.commit()

            qr = qrcode.make(credential_id)

            qr_filename = credential_id + ".png"

            qr.save(os.path.join(QR_FOLDER, qr_filename))

            flash("Visitor registered successfully!", "success")

            return render_template(
                "registration.html",
                qr_image=qr_filename,
                visitor_name=name,
                credential_id=credential_id,
                visitor_id=visitor_id
            )

        except Exception:

            connection.rollback()

            app.logger.exception("Visitor registration failed")

            flash("Visitor registration failed.", "error")

        finally:
            connection.close()

    return render_template("registration.html")


# ==========================================
# AUTHORIZED ID REGISTRATION
# ==========================================

@app.route("/id-register", methods=["GET", "POST"])
def id_register():

    if not admin_logged_in():
        return redirect(url_for("login"))

    if request.method == "POST":

        name = request.form.get("name", "").strip()

        credential_id = request.form.get(
            "credential_id", ""
        ).strip()

        internal_group = request.form.get(
            "internal_group", ""
        ).strip()

        if not name or not credential_id:

            flash("Enter name and barcode value.", "error")

            return redirect(url_for("id_register"))

        connection = get_connection()

        try:

            connection.execute("""
                INSERT INTO authorized_persons
                (name, credential_id, internal_group)
                VALUES (?, ?, ?)
            """, (name, credential_id, internal_group))

            connection.commit()

            flash("ID registered successfully.", "success")

        except Exception as error:

            connection.rollback()

            if "UNIQUE constraint failed" in str(error):

                flash("This ID is already registered.", "error")

            else:

                app.logger.exception("ID registration failed")

                flash("Unable to register ID.", "error")

        finally:
            connection.close()

        return redirect(url_for("id_register"))

    connection = get_connection()

    try:

        records = connection.execute("""
            SELECT id, name, credential_id,
                   current_status, is_active, created_at
            FROM authorized_persons
            ORDER BY id DESC
        """).fetchall()

    finally:
        connection.close()

    return render_template(
        "id_register.html",
        records=records
    )


# ==========================================
# COMMON SCANNER
# ==========================================

@app.route("/scanner")
def scanner():

    if not admin_logged_in():
        return redirect(url_for("login"))

    return render_template("scanner.html")


# ==========================================
# BARCODE AND QR PROCESSING
# Supports both scanner.html endpoint formats
# ==========================================

@app.route("/scan", methods=["POST"])
@app.route("/api/scan", methods=["POST"])
def process_scan():

    if not admin_logged_in():

        return jsonify({
            "ok": False,
            "message": "Please log in again."
        }), 401

    payload = request.get_json(silent=True) or {}

    scanned_value = str(
        payload.get("scanned_data")
        or payload.get("value")
        or ""
    ).strip()

    if not scanned_value:

        return jsonify({
            "ok": False,
            "message": "No scanning data received."
        }), 400

    if len(scanned_value) > 300:

        return jsonify({
            "ok": False,
            "message": "Invalid scanning data."
        }), 400

    connection = get_connection()

    try:

        # ----------------------------------
        # CHECK VISITOR QR
        # ----------------------------------

        visitor = connection.execute("""
            SELECT *
            FROM visitors
            WHERE credential_id = ?
        """, (scanned_value,)).fetchone()

        if visitor:

            if visitor["approval_status"] != "Approved":

                connection.execute("""
                    INSERT INTO scan_events
                    (source_type, source_id, person_name,
                     action, result)
                    VALUES ('VISITOR_QR', ?, ?, 'REJECTED',
                            'NOT_APPROVED')
                """, (visitor["id"], visitor["name"]))

                connection.execute("""
                    INSERT INTO alerts (message, severity)
                    VALUES (?, ?)
                """, (
                    "Unapproved visitor QR scan detected.",
                    "WARNING"
                ))

                connection.commit()

                return jsonify({
                    "ok": False,
                    "message": "Visitor is not approved."
                }), 403

            action = (
                "ENTRY"
                if visitor["current_status"] == "OUTSIDE"
                else "EXIT"
            )

            new_status = (
                "INSIDE" if action == "ENTRY" else "OUTSIDE"
            )

            connection.execute("""
                UPDATE visitors
                SET current_status = ?
                WHERE id = ?
            """, (new_status, visitor["id"]))

            connection.execute("""
                INSERT INTO access_logs
                (visitor_id, action, identification_method)
                VALUES (?, ?, ?)
            """, (visitor["id"], action, "QR-CAMERA"))

            connection.execute("""
                INSERT INTO scan_events
                (source_type, source_id, person_name,
                 credential_value, action, result)
                VALUES ('VISITOR_QR', ?, ?, ?, ?, 'SUCCESS')
            """, (
                visitor["id"],
                visitor["name"],
                visitor["credential_id"],
                action
            ))

            connection.commit()

            return jsonify({
                "ok": True,
                "message": f"{action} recorded successfully.",
                "name": visitor["name"],
                "action": action,
                "status": new_status
            })

        # ----------------------------------
        # CHECK AUTHORIZED COLLEGE ID
        # ----------------------------------

        person = connection.execute("""
            SELECT *
            FROM authorized_persons
            WHERE credential_id = ?
            AND is_active = 1
        """, (scanned_value,)).fetchone()

        if person:

            action = (
                "ENTRY"
                if person["current_status"] == "OUTSIDE"
                else "EXIT"
            )

            new_status = (
                "INSIDE" if action == "ENTRY" else "OUTSIDE"
            )

            connection.execute("""
                UPDATE authorized_persons
                SET current_status = ?
                WHERE id = ?
            """, (new_status, person["id"]))

            connection.execute("""
                INSERT INTO scan_events
                (source_type, source_id, person_name,
                 credential_value, internal_group,
                 action, result)
                VALUES ('COLLEGE_ID', ?, ?, ?, ?, ?, 'SUCCESS')
            """, (
                person["id"],
                person["name"],
                person["credential_id"],
                person["internal_group"],
                action
            ))

            connection.commit()

            return jsonify({
                "ok": True,
                "message": f"{action} recorded successfully.",
                "name": person["name"],
                "action": action,
                "status": new_status
            })

        # ----------------------------------
        # UNKNOWN ID
        # ----------------------------------

        connection.execute("""
            INSERT INTO scan_events
            (source_type, person_name, action, result)
            VALUES ('UNKNOWN', 'Unrecognized ID',
                    'REJECTED', 'UNKNOWN_ID')
        """)

        connection.execute("""
            INSERT INTO alerts (message, severity)
            VALUES (?, ?)
        """, (
            "An unrecognized ID was presented at the scanner.",
            "WARNING"
        ))

        connection.commit()

        return jsonify({
            "ok": False,
            "message": "ID not recognized. Access not recorded."
        }), 404

    except Exception:

        connection.rollback()

        app.logger.exception("Scanning error")

        return jsonify({
            "ok": False,
            "message": "Server error while processing scan."
        }), 500

    finally:
        connection.close()


# ==========================================
# VISITOR RECORDS
# ==========================================

@app.route("/visitors")
def visitors():

    if not admin_logged_in():
        return redirect(url_for("login"))

    search = request.args.get("search", "").strip()

    connection = get_connection()

    try:

        visitor_records = connection.execute("""
            SELECT *
            FROM visitors
            WHERE name LIKE ?
            OR mobile LIKE ?
            OR host LIKE ?
            ORDER BY id DESC
        """, (
            f"%{search}%",
            f"%{search}%",
            f"%{search}%"
        )).fetchall()

    finally:
        connection.close()

    return render_template(
        "visitors.html",
        visitors=visitor_records,
        search=search
    )


# ==========================================
# MANUAL VISITOR ENTRY / EXIT
# ==========================================

@app.route("/toggle_status/<int:visitor_id>", methods=["POST"])
def toggle_status(visitor_id):

    if not admin_logged_in():
        return redirect(url_for("login"))

    connection = get_connection()

    try:

        visitor = connection.execute(
            "SELECT * FROM visitors WHERE id = ?",
            (visitor_id,)
        ).fetchone()

        if visitor is None:

            flash("Visitor not found.", "error")

            return redirect(url_for("visitors"))

        action = (
            "ENTRY"
            if visitor["current_status"] == "OUTSIDE"
            else "EXIT"
        )

        new_status = (
            "INSIDE" if action == "ENTRY" else "OUTSIDE"
        )

        connection.execute("""
            UPDATE visitors
            SET current_status = ?
            WHERE id = ?
        """, (new_status, visitor_id))

        connection.execute("""
            INSERT INTO access_logs
            (visitor_id, action, identification_method)
            VALUES (?, ?, 'MANUAL')
        """, (visitor_id, action))

        connection.commit()

        flash(
            f"Visitor {action.lower()} recorded successfully.",
            "success"
        )

    except Exception:

        connection.rollback()

        app.logger.exception("Visitor status update failed")

        flash("Unable to update visitor status.", "error")

    finally:
        connection.close()

    return redirect(url_for("visitors"))


# ==========================================
# HARDWARE MONITORING
# ==========================================

@app.route("/api/hardware/esp32", methods=["POST"])
def receive_esp32_data():

    expected_token = app.config.get("ESP32_API_TOKEN")
    supplied_token = request.headers.get("X-Device-Token", "")

    if not expected_token:
        return jsonify({
            "ok": False,
            "message": "ESP32 integration is not configured."
        }), 503

    if not secrets.compare_digest(supplied_token, expected_token):
        return jsonify({
            "ok": False,
            "message": "Invalid device token."
        }), 401

    payload = request.get_json(silent=True)

    if not isinstance(payload, dict):
        return jsonify({
            "ok": False,
            "message": "A JSON object is required."
        }), 400

    device_id = payload.get("device_id", "esp32")
    if not isinstance(device_id, str) or not device_id.strip() or len(device_id) > 64:
        return jsonify({
            "ok": False,
            "message": "device_id must be a non-empty string of at most 64 characters."
        }), 400
    device_id = device_id.strip()

    allowed_fields = {
        "device_id", "heartbeat", "rfid_uid", "access_event",
        "servo_status", "system_active", "sensors"
    }
    if set(payload) - allowed_fields:
        return jsonify({
            "ok": False,
            "message": "Payload contains unsupported fields."
        }), 400

    heartbeat = payload.get("heartbeat", True)
    if not isinstance(heartbeat, bool):
        return jsonify({
            "ok": False,
            "message": "heartbeat must be a boolean."
        }), 400

    rfid_uid = payload.get("rfid_uid")
    if rfid_uid is not None and (
        not isinstance(rfid_uid, str) or not rfid_uid.strip() or len(rfid_uid) > 128
    ):
        return jsonify({
            "ok": False,
            "message": "rfid_uid must be a non-empty string of at most 128 characters."
        }), 400

    access_event = payload.get("access_event")
    if access_event is not None and (
        not isinstance(access_event, str)
        or access_event not in {"ENTRY", "EXIT"}
    ):
        return jsonify({
            "ok": False,
            "message": "access_event must be ENTRY or EXIT."
        }), 400

    servo_status = payload.get("servo_status")
    if servo_status is not None and (
        not isinstance(servo_status, str) or not servo_status.strip() or len(servo_status) > 32
    ):
        return jsonify({
            "ok": False,
            "message": "servo_status must be a non-empty string of at most 32 characters."
        }), 400

    system_active = payload.get("system_active")
    if system_active is not None and not isinstance(system_active, bool):
        return jsonify({
            "ok": False,
            "message": "system_active must be a boolean."
        }), 400

    sensors = payload.get("sensors", {})
    if not isinstance(sensors, dict) or len(sensors) > 32:
        return jsonify({
            "ok": False,
            "message": "sensors must be an object with at most 32 readings."
        }), 400
    for name, value in sensors.items():
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", name):
            return jsonify({
                "ok": False,
                "message": "Sensor names must be 1-64 letters, numbers, dots, underscores, or hyphens."
            }), 400
        if isinstance(value, float) and not math.isfinite(value):
            return jsonify({
                "ok": False,
                "message": "Sensor readings must be finite JSON values."
            }), 400
        if not isinstance(value, (str, int, float, bool, type(None))):
            return jsonify({
                "ok": False,
                "message": "Sensor readings must be scalar JSON values."
            }), 400
        if isinstance(value, str) and len(value) > 128:
            return jsonify({
                "ok": False,
                "message": "Text sensor readings must be at most 128 characters."
            }), 400

    if len(request.get_data()) > 8192:
        return jsonify({
            "ok": False,
            "message": "Hardware payload must not exceed 8 KB."
        }), 413

    connection = get_connection()
    try:
        device_status = "CONNECTED" if heartbeat else "NOT CONNECTED"
        connection.execute("""
            UPDATE device_status
            SET status = ?, last_updated = CURRENT_TIMESTAMP
            WHERE device_name = 'ESP32'
        """, (device_status,))

        if rfid_uid:
            connection.execute("""
                UPDATE device_status
                SET status = 'CONNECTED', last_updated = CURRENT_TIMESTAMP
                WHERE device_name = 'RC522 RFID Reader'
            """)

        if servo_status is not None:
            connection.execute("""
                UPDATE device_status
                SET status = 'CONNECTED', last_updated = CURRENT_TIMESTAMP
                WHERE device_name = 'Servo Motor'
            """)

        connection.execute("""
            INSERT INTO hardware_events (device_id, payload)
            VALUES (?, ?)
        """, (device_id, json.dumps(payload, allow_nan=False)))

        connection.commit()
        return jsonify({
            "ok": True,
            "message": "ESP32 data received.",
            "device_id": device_id
        }), 200

    except Exception:
        connection.rollback()
        app.logger.exception("ESP32 data processing failed")
        return jsonify({
            "ok": False,
            "message": "Server error while saving hardware data."
        }), 500

    finally:
        connection.close()


@app.route("/monitoring")
def monitoring():

    if not admin_logged_in():
        return redirect(url_for("login"))

    connection = get_connection()

    try:

        devices = connection.execute("""
            SELECT device_name,
                   CASE
                       WHEN status = 'CONNECTED'
                        AND last_updated < datetime('now', '-60 seconds')
                       THEN 'STALE'
                       ELSE status
                   END AS status,
                   last_updated
            FROM device_status
            ORDER BY device_name
        """).fetchall()

        hardware_events = connection.execute("""
            SELECT device_id, payload, received_at
            FROM hardware_events
            ORDER BY id DESC
            LIMIT 10
        """).fetchall()

        alerts = connection.execute("""
            SELECT *
            FROM alerts
            ORDER BY id DESC
            LIMIT 10
        """).fetchall()

    finally:
        connection.close()

    return render_template(
        "monitoring.html",
        devices=devices,
        hardware_events=hardware_events,
        alerts=alerts
    )


# ==========================================
# APPLICATION START
# ==========================================

if __name__ == "__main__":

    app.run(
        host=os.environ.get("VISITGUARD_HOST", "127.0.0.1"),
        port=5000,
        debug=False
    )