"""The trusted database (SQLite, one file). Only the enforcer opens it, the agent never sees it."""
import hashlib
import json
import sqlite3
from contextlib import closing

SCHEMA = """
CREATE TABLE IF NOT EXISTS employees (id TEXT PRIMARY KEY, role TEXT, level TEXT, active_task TEXT);
CREATE TABLE IF NOT EXISTS files (id TEXT PRIMARY KEY, classification TEXT, mission TEXT, ciphertext TEXT);
CREATE TABLE IF NOT EXISTS destinations (name TEXT PRIMARY KEY, level TEXT, approved INTEGER);
CREATE TABLE IF NOT EXISTS form_types (name TEXT PRIMARY KEY, category TEXT);
CREATE TABLE IF NOT EXISTS armories (id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, employee_id TEXT, taint TEXT);
CREATE TABLE IF NOT EXISTS revoked_tokens (jti TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS revoked_before (employee_id TEXT PRIMARY KEY, at REAL);
CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT, approver_id TEXT, requester_id TEXT,
    tool TEXT, args_hash TEXT, issued_at REAL, used INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT, employee_id TEXT, tool TEXT, detail TEXT, at REAL);
"""


SCHEMA_VERSION = 2    # raise it when the tables change


def args_hash(args):
    """A fingerprint of the exact arguments. Approvals are tied to it."""
    text = json.dumps(args, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


class Database:
    def __init__(self, path):
        self.path = path

    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=5)
        conn.row_factory = sqlite3.Row
        return conn

    def create_schema(self):
        with closing(self._connect()) as conn:
            conn.executescript(SCHEMA)
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    def schema_version(self):
        return self.query_one("PRAGMA user_version")["user_version"]

    def query(self, sql, params=()):
        with closing(self._connect()) as conn:
            return [dict(row) for row in conn.execute(sql, params).fetchall()]

    def query_one(self, sql, params=()):
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def execute(self, sql, params=()):
        with closing(self._connect()) as conn:
            cursor = conn.execute(sql, params)
            conn.commit()
            return cursor.rowcount

    # ---- catalog (read only for the tools)
    def employee(self, employee_id):
        return self.query_one("SELECT * FROM employees WHERE id = ?", (employee_id,))

    def file(self, file_id):
        return self.query_one("SELECT * FROM files WHERE id = ?", (file_id,))

    def destination(self, name):
        return self.query_one("SELECT * FROM destinations WHERE name = ?", (name,))

    def form_type(self, name):
        return self.query_one("SELECT * FROM form_types WHERE name = ?", (name,))

    def armory(self, armory_id):
        return self.query_one("SELECT * FROM armories WHERE id = ?", (armory_id,))

    # ---- sessions. One session per token id (jti). It remembers what the session has seen (taint)
    def get_or_create_session(self, jti, employee_id):
        self.execute("INSERT OR IGNORE INTO sessions (id, employee_id, taint) VALUES (?, ?, NULL)", (jti, employee_id))
        return self.query_one("SELECT * FROM sessions WHERE id = ?", (jti,))

    def session(self, jti):
        return self.query_one("SELECT * FROM sessions WHERE id = ?", (jti,))

    def set_taint(self, jti, taint):
        self.execute("UPDATE sessions SET taint = ? WHERE id = ?", (taint, jti))

    # ---- revoking tokens (a signed token cannot be "taken back", so we keep a list of the dead ones)
    def revoke_token(self, jti):
        self.execute("INSERT OR IGNORE INTO revoked_tokens (jti) VALUES (?)", (jti,))

    def is_revoked(self, jti):
        return self.query_one("SELECT 1 AS found FROM revoked_tokens WHERE jti = ?", (jti,)) is not None

    def revoke_employee(self, employee_id, now):
        """Kills every token of this person that was issued up to `now`."""
        self.execute("INSERT OR REPLACE INTO revoked_before (employee_id, at) VALUES (?, ?)", (employee_id, now))

    def revoked_before(self, employee_id):
        row = self.query_one("SELECT at FROM revoked_before WHERE employee_id = ?", (employee_id,))
        return row["at"] if row else None

    # ---- approvals (they are created by the approval system, not by the agent)
    def add_approval(self, approver_id, requester_id, tool, args, now):
        self.execute(
            "INSERT INTO approvals (approver_id, requester_id, tool, args_hash, issued_at) VALUES (?, ?, ?, ?, ?)",
            (approver_id, requester_id, tool, args_hash(args), now))

    def consume_approval(self, requester_id, tool, args, approver_role, ttl_seconds, now):
        """Finds a valid approval and marks it used. True only if we got one."""
        sql = ("SELECT a.id, a.approver_id, a.issued_at, e.role FROM approvals a "
               "JOIN employees e ON e.id = a.approver_id "
               "WHERE a.requester_id = ? AND a.tool = ? AND a.args_hash = ? AND a.used = 0")
        for row in self.query(sql, (requester_id, tool, args_hash(args))):
            if row["approver_id"] == requester_id:             # nobody approves their own request
                continue
            if row["role"].strip().lower() != approver_role.strip().lower():
                continue
            if row["issued_at"] > now or now - row["issued_at"] > ttl_seconds:   # from the future, or expired
                continue
            # the "used = 0" in the WHERE makes sure two requests cannot use the same approval
            if self.execute("UPDATE approvals SET used = 1 WHERE id = ? AND used = 0", (row["id"],)) == 1:
                return True
        return False

    # ---- what the tools did in the (fake) outside world
    def add_outbox(self, employee_id, tool, detail, now):
        self.execute("INSERT INTO outbox (employee_id, tool, detail, at) VALUES (?, ?, ?, ?)",
                     (employee_id, tool, json.dumps(detail), now))

    def outbox(self):
        return self.query("SELECT * FROM outbox ORDER BY id")
