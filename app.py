from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash, jsonify
)

from database import get_connection, initialize_database

import qrcode
import uuid
import os


# ==========================================
# APPLICATION CONFIGURATION
# ==========================================

app = Flask(__name__)

app.secret_key = os.environ.get(
    "VISITGUARD_SECRET_KEY",
    "VISITGUARD_AI_LOCAL_DEMO_KEY"
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

QR_FOLDER = os.path.join(BASE_DIR, "static", "qr_codes")

os.makedirs(QR_FOLDER, exist_ok=True)

initialize_database()


def admin_logged_in():
    return "admin" in session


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

        if username == "admin" and password == "admin123":

            session["admin"] = username

            return redirect(url_for("dashboard"))

        flash("Invalid username or password.", "error")

    return render_template("login.html")


# ==========================================
# LOGOUT
# ==========================================

@app.route("/logout")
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

@app.route("/monitoring")
def monitoring():

    if not admin_logged_in():
        return redirect(url_for("login"))

    connection = get_connection()

    try:

        devices = connection.execute("""
            SELECT *
            FROM device_status
            ORDER BY device_name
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
        alerts=alerts
    )


# ==========================================
# APPLICATION START
# ==========================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )