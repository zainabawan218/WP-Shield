
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime, timezone

db = SQLAlchemy()


# User Account Table
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc)
    )


# Security Audit Log Table
class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80))
    action = db.Column(db.String(100), nullable=False)
    ip_address = db.Column(db.String(45))
    details = db.Column(db.String(255))
    timestamp = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc)
    )


# Manual Scan History Table
class Scan(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    target = db.Column(db.String(255), nullable=False)
    scan_type = db.Column(db.String(50), nullable=False)
    risk = db.Column(db.String(20), nullable=False)
    total_vulnerabilities = db.Column(db.Integer, default=0)
    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc)
    )


# Manual Scan Vulnerability Results
class ScanResult(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(
        db.Integer,
        db.ForeignKey("scan.id"),
        nullable=False
    )
    plugin_slug = db.Column(db.String(150), nullable=False)
    plugin_version = db.Column(db.String(50), nullable=False)
    vulnerability_title = db.Column(db.String(255))
    severity = db.Column(db.String(20))
    recommendation = db.Column(db.Text)

    scan = db.relationship(
        "Scan",
        backref=db.backref(
            "results",
            lazy=True,
            cascade="all, delete-orphan"
        )
    )


# Automatic Scan History Table
class AutomaticScan(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    target_url = db.Column(db.String(500), nullable=False)
    total_plugins = db.Column(db.Integer, default=0)
    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc)
    )


# Automatically Detected Plugins Table
class AutomaticScanPlugin(db.Model):
    id = db.Column(db.Integer, primary_key=True)

    automatic_scan_id = db.Column(
        db.Integer,
        db.ForeignKey("automatic_scan.id"),
        nullable=False
    )

    plugin_slug = db.Column(
        db.String(150),
        nullable=False
    )

    asset_version = db.Column(
        db.String(100)
    )

    version_verified = db.Column(
        db.Boolean,
        default=False
    )

    scan = db.relationship(
        "AutomaticScan",
        backref=db.backref(
            "plugins",
            lazy=True,
            cascade="all, delete-orphan"
        )
    )
