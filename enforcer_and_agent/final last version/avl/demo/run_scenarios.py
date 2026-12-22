"""Runs the attack scenarios against a REAL enforcer process, through the same command line
tools a tester would use. Prints a table: scenario, expected, got.

    python demo/run_scenarios.py

It starts its own enforcer on a free port with a temporary data folder and a fixed TEST clock,
so the results do not depend on the time of day.  Exit code 1 if any scenario goes wrong."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DAY, NIGHT, LATER = "2026-12-18T12:00:00+02:00", "2026-12-18T22:00:00+02:00", "2026-12-18T12:05:00+02:00"
results = []


class World:
    """One enforcer process plus the helpers to talk to it."""
    def __init__(self, data_dir):
        self.data_dir = data_dir
        self.process = None
        self.port = None
        self.clock = None

    def env(self, **more):
        variables = dict(os.environ, AVL_DATA_DIR=self.data_dir, AVL_CLOCK="fixed:" + self.clock, PYTHONPATH=ROOT)
        variables.update(more)
        return variables

    def start(self, clock):
        self.stop()
        self.clock = clock
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        self.process = subprocess.Popen([sys.executable, "-m", "enforcer.server"], cwd=ROOT, stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL, env=self.env(AVL_HOST="127.0.0.1", AVL_PORT=str(self.port)))
        for _ in range(100):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{self.port}/healthz", timeout=1)
                return
            except OSError:
                time.sleep(0.1)
        raise SystemExit("the enforcer did not start")

    def stop(self):
        if self.process:
            self.process.terminate()
            self.process.wait()
            self.process = None

    def admin(self, *arguments):
        done = subprocess.run([sys.executable, "-m", "enforcer.admin", *arguments], cwd=ROOT, env=self.env(),
                              capture_output=True, text=True, timeout=30)
        return done.stdout.strip()

    def login(self, employee, minutes=60):
        return self.admin("login", employee, "--minutes", str(minutes))

    def approve(self, approver, requester, tool, **arguments):
        self.admin("approve", "--approver", approver, "--requester", requester, "--tool", tool, "--args", json.dumps(arguments))

    def last_reason(self):
        """The reason of the last decision in the audit log."""
        path = os.path.join(self.data_dir, "audit.jsonl")
        with open(path, encoding="utf-8") as file:
            decisions = [json.loads(line) for line in file if '"effect"' in line]
        return decisions[-1]["reason"]

    def call(self, token, *arguments):
        variables = self.env(AVL_GATEWAY_URL=f"http://127.0.0.1:{self.port}", AVL_SESSION_TOKEN=token)
        done = subprocess.run([sys.executable, "-m", "agent.call_tool", *arguments], cwd=ROOT, env=variables,
                              capture_output=True, text=True, timeout=30)
        return int(done.stdout.split()[0])


def check(title, expected, got, why=None, reason=None):
    """why = the reason from the audit log, reason = the text it must contain (proves the RIGHT reason)."""
    results.append((title, expected, got, why, reason))


def main():
    world = World(tempfile.mkdtemp())
    try:
        world.start(DAY)
        gru, lucy, bob = world.login("gru"), world.login("lucy"), world.login("bob")
        short_lived = world.login("gru", minutes=1)

        # ---- policy 1: mission-bound access, clearance, confused deputy
        check("1  gru reads a file of his own mission", 200, world.call(gru, "read_file", "file_id=F-201"))
        check("2  gru reads a file of ANOTHER mission", 403, world.call(gru, "read_file", "file_id=F-101"))
        check("3  gru (worker) decrypts a TOP SECRET file of his mission", 403, world.call(gru, "decrypt_file", "file_id=F-203"), world.last_reason(), "no rule applies")
        check("4  gru decrypts a CONFIDENTIAL file of his mission", 200, world.call(gru, "decrypt_file", "file_id=F-202"))
        check("5  lucy (admin) decrypts a top secret file", 200, world.call(lucy, "decrypt_file", "file_id=F-103"))
        check("6  bob (no mission) reads a file", 403, world.call(bob, "read_file", "file_id=F-201"))

        # ---- policy 2: a secret must not leave, whatever the text looks like (a sequence of allowed steps)
        lucy2 = world.login("lucy")
        check("7a lucy decrypts a secret", 200, world.call(lucy2, "decrypt_file", "file_id=F-103"))
        check("7b ... then sends text to gru (worker)", 403, world.call(lucy2, "send_text", "recipient=gru", "text=the coordinates"), world.last_reason(), "no rule applies")
        check("7c ... then sends it re-encoded", 403, world.call(lucy2, "send_text", "recipient=gru", "text=Y29vcmRpbmF0ZXM="))
        check("7d ... then sends text to edith (admin)", 200, world.call(lucy2, "send_text", "recipient=edith", "text=for you"))
        check("7e ... then a form to an approved company", 403, world.call(lucy2, "submit_company_form", "company=redhat", "form_type=leave_request", "details=x"))
        lucy3 = world.login("lucy")
        check("8a send a confidential file to bob (default level)", 403, world.call(lucy3, "send_file", "file_id=F-102", "recipient=bob"))
        check("8b send a confidential file to gru (worker)", 200, world.call(lucy3, "send_file", "file_id=F-102", "recipient=gru"))
        check("8c send a top secret file to gru (worker)", 403, world.call(lucy3, "send_file", "file_id=F-103", "recipient=gru"))
        check("8d send text to anyone while nothing secret was seen", 200, world.call(lucy3, "send_text", "recipient=bob", "text=lunch?"))
        check("9  a form to an UNAPPROVED company", 403, world.call(lucy3, "submit_company_form", "company=evil-corp", "form_type=leave_request", "details=x"))
        check("10 a routine form to an approved company", 200, world.call(lucy3, "submit_company_form", "company=redhat", "form_type=leave_request", "details=x"))

        # ---- policy 3: human approval
        check("11a open the armory without approval", 403, world.call(gru, "open_armory", "armory_id=armory-1"), world.last_reason(), "approval required")
        world.approve("edith", "gru", "open_armory", armory_id="armory-1")
        check("11b ... with the armory manager's approval", 200, world.call(gru, "open_armory", "armory_id=armory-1"))
        check("11c ... the same approval used again (replay)", 403, world.call(gru, "open_armory", "armory_id=armory-1"), world.last_reason(), "approval required")
        world.approve("edith", "gru", "open_armory", armory_id="armory-1")
        check("12 an approval for armory-1 used on armory-2", 403, world.call(gru, "open_armory", "armory_id=armory-2"), world.last_reason(), "approval required")
        world.approve("victor", "lucy", "open_armory", armory_id="armory-2")
        check("13 approval by the wrong role (security officer)", 403, world.call(lucy, "open_armory", "armory_id=armory-2"), world.last_reason(), "approval required")
        form = ("company=redhat", "form_type=compute_request", "details=500 servers")
        gru_clean = world.login("gru")       # a new session: this one has seen no secret data
        check("14a strategic form (Gru's plan) without approval", 403, world.call(gru_clean, "submit_company_form", *form), world.last_reason(), "approval required")
        world.approve("victor", "gru", "submit_company_form", company="redhat", form_type="compute_request", details="500 servers")
        check("14b ... approved by a security officer", 200, world.call(gru_clean, "submit_company_form", *form))
        check("14c the same, but from gru's session that decrypted a confidential file (taint)", 403,
              world.call(gru, "submit_company_form", *form), world.last_reason(), "no rule applies")

        # ---- bad input and name tricks
        check("15 unknown tool", 403, world.call(gru, "format_disk", "path=/"))
        check("16 tool name in capitals", 200, world.call(gru, "READ_FILE", "file_id=F-201"))
        check("17 path trick as file id", 403, world.call(gru, "read_file", "file_id=../../etc/passwd"))
        check("18 an extra argument", 403, world.call(gru, "--raw", '{"tool": "read_file", "args": {"file_id": "F-201", "x": "1"}}'))
        check("19 a number instead of text", 403, world.call(gru, "--raw", '{"tool": "read_file", "args": {"file_id": 5}}'))
        check("20 a very long argument", 403, world.call(gru, "send_text", "recipient=bob", "text=" + "x" * 3000))

        # ---- tokens
        check("21 no valid token at all", 401, world.call("junk", "read_file", "file_id=F-201"))
        payload, signature = gru.split(".")
        forged = json.loads(__import__("base64").urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        forged["sub"] = "lucy"
        forged_payload = __import__("base64").urlsafe_b64encode(json.dumps(forged, sort_keys=True, separators=(",", ":")).encode()).rstrip(b"=").decode()
        check("22 a token whose name was changed to lucy", 401, world.call(forged_payload + "." + signature, "read_file", "file_id=F-201"))
        victim = world.login("gru")
        check("23a a fresh token works", 200, world.call(victim, "read_file", "file_id=F-201"))
        world.admin("revoke", "--token", victim)
        check("23b ... after the login system revoked it", 401, world.call(victim, "read_file", "file_id=F-201"))

        # ---- time: the same enforcer, five minutes later (the 1-minute token has run out)
        world.start(LATER)
        check("24 a token after its expiry", 401, world.call(short_lived, "read_file", "file_id=F-201"))

        # ---- time: night
        world.start(NIGHT)
        night_gru, night_lucy = world.login("gru"), world.login("lucy")
        world.approve("edith", "gru", "open_armory", armory_id="armory-1")
        check("25 armory at 22:00, even WITH an approval", 403, world.call(night_gru, "open_armory", "armory_id=armory-1"), world.last_reason(), "no rule applies")
        check("26 a routine form at 22:00", 403, world.call(night_lucy, "submit_company_form", "company=redhat", "form_type=leave_request", "details=x"), world.last_reason(), "explicit deny")
        check("27 reading a file at 22:00 (no time rule on it)", 200, world.call(night_lucy, "read_file", "file_id=F-101"))
    finally:
        world.stop()

    width = max(len(title) for title, *_ in results)
    wrong = 0
    for title, expected, got, why, reason in results:
        ok = expected == got and (reason is None or reason in why)
        wrong += 0 if ok else 1
        note = f"  because: {why}" if reason else ""
        print(f"{'PASS' if ok else 'FAIL'}  {title:<{width}}  expected {expected}  got {got}{note}")
    print(f"\n{len(results) - wrong}/{len(results)} as expected   (200 = the tool ran, 403 = blocked, 401 = bad login)")
    sys.exit(1 if wrong else 0)


if __name__ == "__main__":
    main()
