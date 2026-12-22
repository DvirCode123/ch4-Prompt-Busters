"""Audit log: one JSON line per decision. The enforcer only ever APPENDS to it.
Nothing in the agent can read it (it lives in the enforcer's own volume)."""
import json
import threading


class AuditLog:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()

    def write(self, **fields):
        line = json.dumps(fields, ensure_ascii=False, sort_keys=True)
        with self.lock:
            with open(self.path, "a", encoding="utf-8") as file:
                file.write(line + "\n")
