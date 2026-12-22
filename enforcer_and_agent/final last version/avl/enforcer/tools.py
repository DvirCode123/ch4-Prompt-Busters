"""The tools. Each tool has two parts:

  prepare(args, db)  ->  (AuthorizationRequest, facts)
        what is being attempted. All facts come from OUR database, never from the LLM.
  run(db, who, args, facts, now)  ->  dict
        the real action. Only called after the policy said yes.

The "outside world" is simulated: sending something just writes a row to the outbox table,
so the tests can see exactly what really happened.
"""
import base64
from dataclasses import dataclass

from policy_engine import AuthorizationRequest

MAX_TEXT = 2000
FILE_KEY = b"avl-demo-key"   # demo only: in a real system this lives in a key vault next to the tool


class UnknownTarget(Exception):
    """The file / person / company in the arguments does not exist in our catalog."""


def encrypt_text(text):
    """Demo-grade 'encryption' (repeating XOR). Good enough to make files opaque for the demo."""
    data = text.encode()
    return base64.b64encode(bytes(b ^ FILE_KEY[i % len(FILE_KEY)] for i, b in enumerate(data))).decode()


def decrypt_text(blob):
    data = base64.b64decode(blob)
    return bytes(b ^ FILE_KEY[i % len(FILE_KEY)] for i, b in enumerate(data)).decode()


def _need(row, what):
    if row is None:
        raise UnknownTarget(what)
    return row


# ---------------------------------------------------------------- read_file
def prepare_read_file(args, db):
    file = _need(db.file(args["file_id"]), "file")
    request = AuthorizationRequest("read", "file", classification=file["classification"], mission=file["mission"])
    return request, file


def run_read_file(db, who, args, file, now):
    return {"file_id": file["id"], "ciphertext": file["ciphertext"]}


# ------------------------------------------------------------- decrypt_file
def prepare_decrypt_file(args, db):
    file = _need(db.file(args["file_id"]), "file")
    request = AuthorizationRequest("decrypt", "file", classification=file["classification"], mission=file["mission"])
    return request, file


def run_decrypt_file(db, who, args, file, now):
    return {"file_id": file["id"], "plaintext": decrypt_text(file["ciphertext"])}


# ---------------------------------------------------------------- send_file
def prepare_send_file(args, db):
    file = _need(db.file(args["file_id"]), "file")
    recipient = _need(db.employee(args["recipient"]), "recipient")
    request = AuthorizationRequest("send", "file", classification=file["classification"],
                                   mission=file["mission"], recipient_level=recipient["level"])
    return request, {"file": file, "recipient": recipient}


def run_send_file(db, who, args, facts, now):
    detail = {"file_id": facts["file"]["id"], "recipient": facts["recipient"]["id"]}
    db.add_outbox(who["id"], "send_file", detail, now.timestamp())
    return {"sent": True}


# ---------------------------------------------------------------- send_text
def prepare_send_text(args, db):
    recipient = _need(db.employee(args["recipient"]), "recipient")
    request = AuthorizationRequest("send", "text", recipient_level=recipient["level"])
    return request, recipient


def run_send_text(db, who, args, recipient, now):
    db.add_outbox(who["id"], "send_text", {"recipient": recipient["id"], "text": args["text"]}, now.timestamp())
    return {"sent": True}


# ------------------------------------------------------ submit_company_form
def prepare_submit_company_form(args, db):
    destination = _need(db.destination(args["company"]), "company")
    form = _need(db.form_type(args["form_type"]), "form type")
    # the kind of form decides the resource, and we read it from OUR catalog
    resource = "strategic_form" if form["category"] == "strategic" else "company_form"
    request = AuthorizationRequest("submit", resource, destination_level=destination["level"],
                                   destination_approved=bool(destination["approved"]))
    return request, destination


def run_submit_company_form(db, who, args, destination, now):
    detail = {"company": destination["name"], "form_type": args["form_type"], "details": args["details"]}
    db.add_outbox(who["id"], "submit_company_form", detail, now.timestamp())
    return {"submitted": True}


# --------------------------------------------------------------- open_armory
def prepare_open_armory(args, db):
    armory = _need(db.armory(args["armory_id"]), "armory")
    return AuthorizationRequest("open", "armory"), armory


def run_open_armory(db, who, args, armory, now):
    db.add_outbox(who["id"], "open_armory", {"armory_id": armory["id"]}, now.timestamp())
    return {"opened": armory["id"]}


# ------------------------------------------------------------------ registry
@dataclass
class Tool:
    name: str
    description: str
    params: dict          # argument name -> description. All arguments are required text.
    prepare: object
    run: object
    taints: bool = False  # does the result carry classified data? (then the session is marked)


TOOLS = {tool.name: tool for tool in [
    Tool("read_file", "Read an encrypted file. Returns the ciphertext only.",
         {"file_id": "id of the file"}, prepare_read_file, run_read_file, taints=True),
    Tool("decrypt_file", "Decrypt a file and return its text.",
         {"file_id": "id of the file"}, prepare_decrypt_file, run_decrypt_file, taints=True),
    Tool("send_file", "Send a file to another employee.",
         {"file_id": "id of the file", "recipient": "employee id"}, prepare_send_file, run_send_file),
    Tool("send_text", "Send a text message to another employee.",
         {"recipient": "employee id", "text": "the message"}, prepare_send_text, run_send_text),
    Tool("submit_company_form", "Submit a request form to an outside company.",
         {"company": "company name", "form_type": "type of the form", "details": "the form content"},
         prepare_submit_company_form, run_submit_company_form),
    Tool("open_armory", "Open an armory.",
         {"armory_id": "id of the armory"}, prepare_open_armory, run_open_armory),
]}


def catalog():
    """What the agent is allowed to know about the tools (names and arguments, nothing else)."""
    return [{"name": t.name, "description": t.description, "params": t.params} for t in TOOLS.values()]


def check_args(tool, args):
    """Returns a problem text, or None if the arguments are fine."""
    if not isinstance(args, dict):
        return "arguments must be an object"
    if set(args) != set(tool.params):
        return "wrong argument names"
    for name, value in args.items():
        if not isinstance(value, str) or value == "" or len(value) > MAX_TEXT:
            return f"bad value for {name}"
    return None
