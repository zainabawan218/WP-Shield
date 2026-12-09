
import secrets
from pathlib import Path
from functools import wraps
from io import BytesIO
from xml.sax.saxutils import escape

from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, abort, send_file
)

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
)

from database import (
    db, User, AuditLog, Scan, ScanResult,
    AutomaticScan, AutomaticScanPlugin
)

from scanner import scan_plugin
from auto_scanner import detect_plugins

from security import (
    hash_password,
    verify_password,
    generate_csrf_token,
    verify_csrf_token
)


# ==========================================
# CREATE FLASK APPLICATION
# ==========================================

app = Flask(__name__)

instance_dir = Path(app.instance_path)
instance_dir.mkdir(parents=True, exist_ok=True)

secret_file = instance_dir / "secret.key"

if not secret_file.exists():
    secret_file.write_text(
        secrets.token_hex(32),
        encoding="utf-8"
    )

app.config["SECRET_KEY"] = secret_file.read_text(
    encoding="utf-8"
).strip()

app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///wp_shield.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = False  # Local development only

db.init_app(app)

with app.app_context():
    db.create_all()


# ==========================================
# SECURITY FUNCTIONS
# ==========================================

def record_event(username, action, details=""):

    log = AuditLog(
        username=username,
        action=action,
        ip_address=request.remote_addr,
        details=details
    )

    db.session.add(log)
    db.session.commit()


@app.after_request
def add_security_headers(response):

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"

    return response


@app.before_request
def protect_forms():

    if "csrf_token" not in session:
        session["csrf_token"] = generate_csrf_token()

    if request.method == "POST":

        session_token = session.get("csrf_token")
        form_token = request.form.get("csrf_token")

        if not verify_csrf_token(session_token, form_token):
            abort(400, description="Invalid or missing CSRF token.")


def login_required(view):

    @wraps(view)
    def wrapped_view(*args, **kwargs):

        if "user_id" not in session:
            flash("Please login first.", "error")
            return redirect(url_for("login"))

        return view(*args, **kwargs)

    return wrapped_view


# ==========================================
# HOME ROUTE
# ==========================================

@app.route("/")
def home():

    if "user_id" in session:
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))


# ==========================================
# ADMIN SETUP
# ==========================================

@app.route("/setup", methods=["GET", "POST"])
def setup():

    if User.query.first():
        return redirect(url_for("login"))

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or len(username) < 3 or len(username) > 80:
            flash("Username must be 3-80 characters.", "error")

        elif len(password) < 12:
            flash("Password must contain at least 12 characters.", "error")

        elif not any(c.isalpha() for c in password) or not any(
            c.isdigit() for c in password
        ):
            flash("Password must contain letters and numbers.", "error")

        else:

            admin = User(
                username=username,
                password_hash=hash_password(password)
            )

            db.session.add(admin)
            db.session.commit()

            record_event(username, "ADMIN_ACCOUNT_CREATED")

            session.clear()
            session["user_id"] = admin.id

            flash("Admin account created successfully!", "success")

            return redirect(url_for("dashboard"))

    return render_template("setup.html")


# ==========================================
# ADMIN LOGIN
# ==========================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if not User.query.first():
        return redirect(url_for("setup"))

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = User.query.filter_by(username=username).first()

        if user and verify_password(user.password_hash, password):

            session.clear()
            session["user_id"] = user.id

            record_event(username, "LOGIN_SUCCESS")

            return redirect(url_for("dashboard"))

        record_event(username[:80], "LOGIN_FAILED")

        flash("Invalid username or password.", "error")

    return render_template("login.html")


# ==========================================
# ADMIN DASHBOARD
# ==========================================

@app.route("/dashboard")
@login_required
def dashboard():

    user = db.session.get(User, session["user_id"])

    if user is None:
        session.clear()
        return redirect(url_for("login"))

    total_logs = AuditLog.query.count()

    recent_logs = AuditLog.query.order_by(
        AuditLog.timestamp.desc()
    ).limit(10).all()

    return render_template(
        "dashboard.html",
        user=user,
        total_logs=total_logs,
        recent_logs=recent_logs
    )


# ==========================================
# MANUAL PLUGIN SCANNER
# ==========================================

@app.route("/scan", methods=["GET", "POST"])
@login_required
def manual_scan():

    if request.method == "POST":

        plugin_slug = request.form.get(
            "plugin_slug", ""
        ).strip().lower()

        plugin_version = request.form.get(
            "plugin_version", ""
        ).strip()

        result = scan_plugin(plugin_slug, plugin_version)

        if "error" in result:
            flash(result["error"], "error")
            return redirect(url_for("manual_scan"))

        vulnerabilities = result["vulnerabilities"]
        risk = result["risk"]

        try:

            new_scan = Scan(
                target=plugin_slug,
                scan_type="Manual",
                risk=risk,
                total_vulnerabilities=len(vulnerabilities)
            )

            db.session.add(new_scan)
            db.session.flush()

            for vulnerability in vulnerabilities:

                scan_result = ScanResult(
                    scan_id=new_scan.id,
                    plugin_slug=plugin_slug,
                    plugin_version=plugin_version,
                    vulnerability_title=vulnerability["title"],
                    severity=vulnerability["severity"],
                    recommendation=vulnerability["recommendation"]
                )

                db.session.add(scan_result)

            db.session.commit()

            user = db.session.get(User, session["user_id"])

            record_event(
                user.username if user else "Unknown",
                "PLUGIN_SCAN_COMPLETED",
                f"Plugin: {plugin_slug}, Risk: {risk}"
            )

            return redirect(
                url_for("scan_result", scan_id=new_scan.id)
            )

        except Exception:

            db.session.rollback()
            app.logger.exception("Plugin scan database error")

            flash(
                "Could not save scan result. Please try again.",
                "error"
            )

            return redirect(url_for("manual_scan"))

    return render_template("scan.html")


# ==========================================
# DISPLAY MANUAL SCAN RESULT
# ==========================================

@app.route("/scan-result/<int:scan_id>")
@login_required
def scan_result(scan_id):

    scan = db.session.get(Scan, scan_id)

    if scan is None:
        abort(404)

    return render_template("scan_result.html", scan=scan)


# ==========================================
# DOWNLOAD MANUAL PDF REPORT
# ==========================================

@app.route("/download-report/<int:scan_id>")
@login_required
def download_report(scan_id):

    scan = db.session.get(Scan, scan_id)

    if scan is None:
        abort(404)

    pdf_buffer = BytesIO()

    document = SimpleDocTemplate(
        pdf_buffer,
        pagesize=A4,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40
    )

    styles = getSampleStyleSheet()
    story = []

    story.append(Paragraph("WP SHIELD SECURITY REPORT", styles["Title"]))
    story.append(Spacer(1, 20))
    story.append(Paragraph("Scan Information", styles["Heading2"]))

    scan_data = [
        ["Scan ID", str(scan.id)],
        ["Plugin Name", escape(scan.target or "Unknown")],
        ["Scan Type", escape(scan.scan_type or "Unknown")],
        ["Risk Level", escape(scan.risk or "Unknown")],
        ["Total Vulnerabilities", str(scan.total_vulnerabilities)],
        ["Scan Date", str(scan.created_at)]
    ]

    info_table = Table(scan_data, colWidths=[2 * inch, 4 * inch])

    info_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.lightgrey),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    story.append(info_table)
    story.append(Spacer(1, 25))
    story.append(Paragraph("Vulnerability Details", styles["Heading2"]))

    results = scan.results

    if results:

        for index, item in enumerate(results, start=1):

            story.append(Paragraph(
                f"{index}. {escape(item.vulnerability_title or 'Untitled Vulnerability')}",
                styles["Heading3"]
            ))

            story.append(Paragraph(
                f"Plugin: {escape(item.plugin_slug or 'Unknown')}",
                styles["Normal"]
            ))

            story.append(Paragraph(
                f"Plugin Version: {escape(item.plugin_version or 'Unknown')}",
                styles["Normal"]
            ))

            story.append(Paragraph(
                f"Severity: {escape(item.severity or 'Unknown')}",
                styles["Normal"]
            ))

            story.append(Spacer(1, 5))

            story.append(Paragraph(
                "Recommendation: " +
                escape(item.recommendation or "No recommendation available."),
                styles["Normal"]
            ))

            story.append(Spacer(1, 15))

    else:

        story.append(Paragraph(
            "No vulnerabilities were found in this scan.",
            styles["Normal"]
        ))

    story.append(Spacer(1, 20))
    story.append(Paragraph("Important Testing Notice", styles["Heading2"]))

    story.append(Paragraph(
        "This report is generated using the WP Shield demonstration "
        "vulnerability dataset. It is intended for educational and "
        "project demonstration purposes and does not represent a "
        "complete real-world security assessment.",
        styles["Normal"]
    ))

    document.build(story)
    pdf_buffer.seek(0)

    user = db.session.get(User, session["user_id"])

    record_event(
        user.username if user else "Unknown",
        "MANUAL_PDF_DOWNLOADED",
        f"Manual Scan Report ID: {scan.id}"
    )

    return send_file(
        pdf_buffer,
        as_attachment=True,
        download_name=f"wp-shield-scan-{scan.id}-report.pdf",
        mimetype="application/pdf"
    )


# ==========================================
# AUTOMATIC WORDPRESS PLUGIN DETECTION
# ==========================================

@app.route("/automatic-scan", methods=["GET", "POST"])
@login_required
def automatic_scan():

    result = None

    if request.method == "POST":

        target_url = request.form.get(
            "target_url", ""
        ).strip()

        result = detect_plugins(target_url)

        if "error" not in result:

            try:

                new_scan = AutomaticScan(
                    target_url=target_url,
                    total_plugins=result["total_plugins"]
                )

                db.session.add(new_scan)
                db.session.flush()

                # Save each detected plugin
                for plugin in result["plugins"]:

                    new_plugin = AutomaticScanPlugin(
                        automatic_scan_id=new_scan.id,
                        plugin_slug=plugin["plugin_slug"],
                        asset_version=plugin.get("asset_version"),
                        version_verified=plugin.get(
                            "version_verified", False
                        )
                    )

                    db.session.add(new_plugin)

                db.session.commit()

                user = db.session.get(User, session["user_id"])

                record_event(
                    user.username if user else "Unknown",
                    "AUTOMATIC_PLUGIN_DETECTION",
                    f"Plugins detected: {result['total_plugins']}"
                )

                result["saved_scan_id"] = new_scan.id

            except Exception:

                db.session.rollback()

                app.logger.exception(
                    "Automatic scan database error"
                )

                flash(
                    "Could not save automatic scan history.",
                    "error"
                )

    return render_template(
        "automatic_scan.html",
        result=result
    )


# ==========================================
# DOWNLOAD AUTOMATIC SCAN PDF REPORT
# ==========================================

@app.route("/download-automatic-report/<int:scan_id>")
@login_required
def download_automatic_report(scan_id):

    scan = db.session.get(AutomaticScan, scan_id)

    if scan is None:
        abort(404)

    pdf_buffer = BytesIO()

    document = SimpleDocTemplate(
        pdf_buffer,
        pagesize=A4,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40
    )

    styles = getSampleStyleSheet()
    story = []

    story.append(Paragraph(
        "WP SHIELD AUTOMATIC SCAN REPORT",
        styles["Title"]
    ))

    story.append(Spacer(1, 20))
    story.append(Paragraph("Scan Information", styles["Heading2"]))

    scan_data = [
        ["Scan ID", str(scan.id)],
        ["Website URL", escape(scan.target_url)],
        ["Total Plugins Detected", str(scan.total_plugins)],
        ["Scan Date", str(scan.created_at)]
    ]

    info_table = Table(
        scan_data,
        colWidths=[2 * inch, 4 * inch]
    )

    info_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.lightgrey),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    story.append(info_table)
    story.append(Spacer(1, 25))
    story.append(Paragraph("Detected Plugins", styles["Heading2"]))

    if scan.plugins:

        plugin_data = [
            ["Plugin Slug", "Asset Version", "Version Status"]
        ]

        for plugin in scan.plugins:

            plugin_data.append([
                escape(plugin.plugin_slug),
                escape(plugin.asset_version or "Not visible"),
                "Verified" if plugin.version_verified else "Unverified"
            ])

        plugin_table = Table(
            plugin_data,
            colWidths=[2.5 * inch, 1.7 * inch, 1.8 * inch],
            repeatRows=1
        )

        plugin_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("PADDING", (0, 0), (-1, -1), 7),
            ("VALIGN", (0, 0), (-1, -1), "TOP")
        ]))

        story.append(plugin_table)

    else:

        story.append(Paragraph(
            "No publicly visible plugin paths were detected.",
            styles["Normal"]
        ))

    story.append(Spacer(1, 25))
    story.append(Paragraph("Important Testing Notice", styles["Heading2"]))

    story.append(Paragraph(
        "This report lists plugins detected from publicly visible "
        "website HTML only. It does not confirm all installed plugins, "
        "their actual versions, or security vulnerabilities. "
        "Asset versions are unverified unless explicitly confirmed.",
        styles["Normal"]
    ))

    document.build(story)
    pdf_buffer.seek(0)

    user = db.session.get(User, session["user_id"])

    record_event(
        user.username if user else "Unknown",
        "AUTOMATIC_PDF_DOWNLOADED",
        f"Automatic Scan Report ID: {scan.id}"
    )

    return send_file(
        pdf_buffer,
        as_attachment=True,
        download_name=f"wp-shield-automatic-scan-{scan.id}.pdf",
        mimetype="application/pdf"
    )

# ==========================================
# ADMIN ACTIVITY LOGS
# ==========================================

@app.route("/activity-logs")
@login_required
def activity_logs():

    logs = AuditLog.query.order_by(
        AuditLog.timestamp.desc()
    ).all()

    return render_template(
        "activity_logs.html",
        logs=logs
    )
# ==========================================
# AUTOMATIC SCAN HISTORY
# ==========================================

@app.route("/automatic-scan-history")
@login_required
def automatic_scan_history():

    scans = AutomaticScan.query.order_by(
        AutomaticScan.created_at.desc()
    ).all()

    return render_template(
        "automatic_scan_history.html",
        scans=scans
    )


# ==========================================
# MANUAL SCAN HISTORY
# ==========================================

@app.route("/scan-history")
@login_required
def scan_history():

    scans = Scan.query.order_by(
        Scan.created_at.desc()
    ).all()

    return render_template(
        "scan_history.html",
        scans=scans
    )


# ==========================================
# SECURE LOGOUT
# ==========================================

@app.route("/logout", methods=["POST"])
@login_required
def logout():

    user = db.session.get(User, session["user_id"])

    record_event(
        user.username if user else "Unknown",
        "LOGOUT"
    )

    session.clear()

    flash("You have been logged out.", "success")

    return redirect(url_for("login"))


# ==========================================
# RUN APPLICATION
# ==========================================

if __name__ == "__main__":

    app.run(
        debug=True,
        use_reloader=False
    )
