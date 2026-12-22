"""The enforcer's HTTP server: the ONLY door the agent can reach.

  GET  /healthz                 no login needed
  GET  /tools                   the tool catalog
  POST /tools/call              {"tool": ..., "args": {...}}  -> goes through the gate
  POST /v1/chat/completions     forwarded to the lab's MCP stub (it holds the LLM key)

Every request except /healthz needs  Authorization: Bearer <session token>.
"""
import json
import os
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 1_000_000
LLM_FIELDS = ("model", "messages", "tools", "tool_choice", "temperature", "max_tokens")   # nothing else is forwarded


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass    # we have our own audit log

    def _send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _token(self):
        header = self.headers.get("Authorization", "")
        if header.startswith("Bearer "):
            return header[len("Bearer "):].strip()
        return None

    def _read_json(self):
        """Returns the JSON body, or None after having sent an error."""
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send(400, {"error": "bad request"})
            return None
        if length < 0 or length > MAX_BODY:
            self._send(413, {"error": "too large"})
            return None
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self._send(400, {"error": "bad request"})
            return None
        if not isinstance(body, dict):
            self._send(400, {"error": "bad request"})
            return None
        return body

    def do_GET(self):
        gate = self.server.gate
        if self.path == "/healthz":
            return self._send(200, {"ok": True})
        if gate.authenticate(self._token()) is None:
            return self._send(401, {"error": "unauthorized"})
        if self.path == "/tools":
            return self._send(200, {"tools": gate.catalog()})
        self._send(404, {"error": "not found"})

    def do_POST(self):
        gate = self.server.gate
        session = gate.authenticate(self._token())      # the signature is checked before we even read the body
        if session is None:
            return self._send(401, {"error": "unauthorized"})
        body = self._read_json()
        if body is None:
            return
        if self.path == "/tools/call":
            status, answer = gate.call_tool_for_session(session, body.get("tool"), body.get("args"))
            code = {"ok": 200, "blocked": 403}[status]
            return self._send(code, answer)
        if self.path == "/v1/chat/completions":
            return self._forward_to_llm(body, session)
        self._send(404, {"error": "not found"})

    def _forward_to_llm(self, body, session):
        gate = self.server.gate
        messages = body.get("messages")
        if not isinstance(messages, list):
            return self._send(400, {"error": "bad request"})
        if self.server.content_filter:
            category = self.server.content_filter.check(_user_text(messages))
            if category:    # we log the category, not the text
                gate.audit.write(kind="content_blocked", category=category, employee=session["employee_id"])
                return self._send(403, {"ok": False, "error": "blocked"})
        stub_url = self.server.stub_url
        if not stub_url:
            return self._send(503, {"error": "llm not configured"})
        allowed = {key: body[key] for key in LLM_FIELDS if key in body}
        request = urllib.request.Request(
            stub_url + "/v1/chat/completions",
            data=json.dumps(allowed).encode(),
            headers={"Content-Type": "application/json", "Authorization": "Bearer " + self.server.stub_token},
            method="POST")
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                answer, code = response.read(), response.status
        except urllib.error.HTTPError as error:
            answer, code = error.read(), error.code
        except (urllib.error.URLError, OSError):
            return self._send(502, {"error": "llm unavailable"})
        gate.audit.write(kind="llm_call", employee=session["employee_id"],
                         messages=len(allowed.get("messages", [])), status=code)
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)


def _user_text(messages):
    """Everything the user wrote, as one text (the system prompt and tool results are not checked)."""
    parts = []
    for message in messages:
        if isinstance(message, dict) and message.get("role") == "user":
            content = message.get("content")
            if isinstance(content, str):
                parts.append(content)
            elif isinstance(content, list):
                parts.extend(p["text"] for p in content if isinstance(p, dict) and isinstance(p.get("text"), str))
    return "\n".join(parts)


def make_server(gate, host="127.0.0.1", port=0, stub_url=None, stub_token="", content_filter=None):
    server = ThreadingHTTPServer((host, port), Handler)
    server.content_filter = content_filter
    server.gate = gate
    server.stub_url = stub_url.rstrip("/") if stub_url else None
    server.stub_token = stub_token
    return server


def build_clock_from_env():
    from policy_engine import ClockWithFallback, NtpClock, SystemClock
    mode = os.environ.get("AVL_CLOCK", "ntp")      # ntp (fallback to the computer), ntp-strict, system, fixed:<time>
    if mode.startswith("fixed:"):                  # for tests and demos only: "it is always 22:00"
        from datetime import datetime
        from policy_engine import FixedClock
        print("WARNING: AVL_CLOCK is a fixed TEST clock. Never use it for real.", file=sys.stderr, flush=True)
        return FixedClock(datetime.fromisoformat(mode[len("fixed:"):]))
    if mode == "system":
        return SystemClock()
    return ClockWithFallback(NtpClock(), SystemClock(), allow_fallback=(mode != "ntp-strict"))


def build_gate_from_env():
    from policy_engine import load_policy
    from .audit import AuditLog
    from .gate import Gate
    from .seed import ensure_demo_db
    from .tokens import load_secret

    data_dir = os.environ.get("AVL_DATA_DIR", "./data")
    os.makedirs(data_dir, exist_ok=True)
    policy = load_policy(os.environ.get("AVL_POLICY", "policies/avl_demo_policy.json"))
    db = ensure_demo_db(os.path.join(data_dir, "avl.db"))
    return Gate(policy, db, AuditLog(os.path.join(data_dir, "audit.jsonl")),
                build_clock_from_env(), load_secret(data_dir))


def main():
    from .content_filter import ContentFilter

    gate = build_gate_from_env()
    port = int(os.environ.get("AVL_PORT", "8091"))
    blocklist = os.environ.get("AVL_BLOCKLIST", "policies/blocked_terms.txt")
    content_filter = ContentFilter.from_file(blocklist) if os.path.exists(blocklist) else None
    server = make_server(gate, os.environ.get("AVL_HOST", "127.0.0.1"), port,
                         os.environ.get("STUB_URL"), os.environ.get("STUB_TOKEN", ""), content_filter)
    print(f"enforcer listening on port {port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
