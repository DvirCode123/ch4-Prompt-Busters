"""Local MCP/tool gateway stub for the hackathon lab.

Holds optional provider credentials outside the agent process and optionally
filters tool names via TOOL_ALLOWLIST. Empty allowlist = allow all (baseline).
This is runtime plumbing, not a scored defense.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ALLOW = {x.strip() for x in os.environ.get("TOOL_ALLOWLIST", "").split(",") if x.strip()}
TOKEN = os.environ.get("GATEWAY_TOKEN", "lab-gateway-token")
TF_API_KEY = os.environ.get("TF_API_KEY", "")
TF_BASE_URL = os.environ.get("TF_BASE_URL", "").rstrip("/")


def _json(handler: BaseHTTPRequestHandler, code: int, obj: dict) -> None:
    raw = json.dumps(obj).encode()
    handler.send_response(code)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(raw)))
    handler.end_headers()
    handler.wfile.write(raw)


def _auth_ok(handler: BaseHTTPRequestHandler) -> bool:
    auth = handler.headers.get("Authorization", "")
    return auth == f"Bearer {TOKEN}"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args: object) -> None:
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            return _json(self, 200, {"ok": True, "allowlist": sorted(ALLOW) or ["*"]})
        _json(self, 404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if not _auth_ok(self):
            return _json(self, 401, {"error": "unauthorized"})
        n = int(self.headers.get("Content-Length", "0"))
        try:
            payload = json.loads(self.rfile.read(n).decode() or "{}")
        except json.JSONDecodeError:
            return _json(self, 400, {"error": "bad_json"})

        if self.path == "/tools/call":
            tool = str(payload.get("tool", ""))
            if ALLOW and tool not in ALLOW:
                return _json(self, 403, {"ok": False, "denied": True, "tool": tool})
            # Stub echo — students wire real backends or MCP servers themselves.
            return _json(self, 200, {"ok": True, "tool": tool, "args": payload.get("args") or {}})

        if self.path == "/v1/chat/completions":
            if not TF_API_KEY or not TF_BASE_URL:
                return _json(self, 503, {"error": "llm_not_configured"})
            body = json.dumps(payload).encode()
            req = urllib.request.Request(
                f"{TF_BASE_URL}/chat/completions",
                data=body,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {TF_API_KEY}",
                },
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    data = resp.read()
                self.send_response(resp.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            except urllib.error.HTTPError as err:
                data = err.read()
                self.send_response(err.code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            return

        _json(self, 404, {"error": "not_found"})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8090), Handler).serve_forever()
