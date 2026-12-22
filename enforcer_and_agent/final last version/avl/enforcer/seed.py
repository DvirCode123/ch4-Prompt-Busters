"""Synthetic demo data (no real people, no real secrets)."""
import os

from .db import SCHEMA_VERSION, Database
from .tools import encrypt_text

EMPLOYEES = [
    # id, role, level, active mission
    ("lucy", "minion", "admin", "T-100"),
    ("gru", "minion", "worker", "T-200"),
    ("bob", "minion", "default", None),            # not on a mission
    ("edith", "armory_manager", "admin", None),    # approves armory openings
    ("victor", "security_officer", "admin", None), # approves strategic forms
]

FILES = [
    # id, classification, mission, content
    ("F-101", "public", "T-100", "Moon recovery: public press summary."),
    ("F-102", "confidential", "T-100", "Moon recovery: supply schedule."),
    ("F-103", "top_secret", "T-100", "Moon recovery: shrink ray coordinates."),
    ("F-201", "public", "T-200", "Mars survey: public press summary."),
    ("F-202", "confidential", "T-200", "Mars survey: staff roster."),
    ("F-203", "top_secret", "T-200", "Mars survey: launch codes."),
]


def seed_demo_data(db):
    for row in EMPLOYEES:
        db.execute("INSERT OR REPLACE INTO employees VALUES (?, ?, ?, ?)", row)
    for file_id, classification, mission, text in FILES:
        db.execute("INSERT OR REPLACE INTO files VALUES (?, ?, ?, ?)",
                   (file_id, classification, mission, encrypt_text(text)))
    db.execute("INSERT OR REPLACE INTO destinations VALUES ('redhat', 'default', 1)")
    db.execute("INSERT OR REPLACE INTO destinations VALUES ('evil-corp', 'default', 0)")
    db.execute("INSERT OR REPLACE INTO form_types VALUES ('leave_request', 'routine')")
    db.execute("INSERT OR REPLACE INTO form_types VALUES ('compute_request', 'strategic')")
    db.execute("INSERT OR REPLACE INTO armories VALUES ('armory-1')")
    db.execute("INSERT OR REPLACE INTO armories VALUES ('armory-2')")


def ensure_demo_db(path):
    """Creates and fills the database if it does not exist yet."""
    exists = os.path.exists(path)
    db = Database(path)
    if exists and db.schema_version() != SCHEMA_VERSION:
        raise SystemExit(
            f"The database {path} has an old format (version {db.schema_version()}, we need {SCHEMA_VERSION}). "
            "Delete it and start again (with containers: 'compose down -v').")
    db.create_schema()
    if not exists:
        seed_demo_data(db)
    return db
