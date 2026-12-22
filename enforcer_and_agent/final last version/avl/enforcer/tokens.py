"""Signed session tokens (a small cousin of JWT).

A token looks like     <payload>.<signature>     (both parts base64url text)

  payload    JSON: {"sub": employee id, "jti": random token id, "iat": issued at, "exp": expires at,
                    "aud": "avl-enforcer"}
  signature  HMAC-SHA256(secret, payload text)

Anyone can READ the payload. Nobody can CHANGE it without the secret, because the signature would
no longer fit. The token says WHO the person is, never what the person may do: role and level are
read from our database on every request, so a demotion works at once.
There is no "alg" field on purpose: the algorithm is fixed, so nobody can talk us into "none".
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import time

AUDIENCE = "avl-enforcer"
MAX_TTL = 24 * 3600     # no token may live longer than a day
LEEWAY = 5              # seconds of clock difference we accept for "issued at"


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _sign(secret, text):
    return hmac.new(secret, text.encode(), hashlib.sha256).digest()


def issue_token(secret, employee_id, now, ttl_seconds, jti=None):
    """Called by the login system (admin.py), never by the agent."""
    if not 0 < ttl_seconds <= MAX_TTL:
        raise ValueError(f"ttl must be between 1 and {MAX_TTL} seconds")
    issued = int(now.timestamp())
    claims = {"sub": employee_id, "jti": jti or secrets.token_hex(16),
              "iat": issued, "exp": issued + ttl_seconds, "aud": AUDIENCE}
    payload = _b64(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode())
    return payload + "." + _b64(_sign(secret, payload))


def check_token(secret, token, now):
    """Returns (claims, None) for a good token, or (None, reason). The reason is for the audit log only."""
    if not isinstance(token, str) or token.count(".") != 1:
        return None, "malformed token"
    payload_text, signature_text = token.split(".")
    try:
        payload_bytes = _unb64(payload_text)
        signature = _unb64(signature_text)
    except ValueError:
        return None, "malformed token"
    # the text must be exactly what we would have written (no extra characters)
    if _b64(payload_bytes) != payload_text or _b64(signature) != signature_text:
        return None, "malformed token"

    # the signature is checked BEFORE we look inside the payload
    if not hmac.compare_digest(signature, _sign(secret, payload_text)):
        return None, "bad signature"

    try:
        claims = json.loads(payload_bytes)
    except ValueError:
        return None, "malformed token"
    if not isinstance(claims, dict):
        return None, "malformed token"
    for name in ("sub", "jti"):
        if not isinstance(claims.get(name), str) or claims[name] == "":
            return None, "bad claims"
    for name in ("iat", "exp"):
        if not isinstance(claims.get(name), int) or isinstance(claims.get(name), bool):
            return None, "bad claims"
    if claims.get("aud") != AUDIENCE or not 0 < claims["exp"] - claims["iat"] <= MAX_TTL:
        return None, "bad claims"

    moment = int(now.timestamp())
    if claims["iat"] > moment + LEEWAY:
        return None, "token not valid yet"
    if moment >= claims["exp"]:
        return None, "token expired"
    return claims, None


def load_secret(data_dir):
    """The signing key. From AVL_TOKEN_SECRET if set, otherwise from <data dir>/token.key, which is
    created on first use. Both the server and the login tool need the same key, so it lives in the
    enforcer's own data folder (never in the agent)."""
    from_env = os.environ.get("AVL_TOKEN_SECRET")
    if from_env:
        if len(from_env) < 32:
            raise SystemExit("AVL_TOKEN_SECRET must be at least 32 characters")
        return from_env.encode()

    path = os.path.join(data_dir, "token.key")
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)   # fails if it exists
        with os.fdopen(descriptor, "w") as file:
            file.write(secrets.token_hex(32))
    except FileExistsError:
        pass
    for _ in range(20):         # another process may be in the middle of writing it
        with open(path, encoding="utf-8") as file:
            key = file.read().strip()
        if len(key) >= 32:
            return key.encode()
        time.sleep(0.05)
    raise SystemExit(f"cannot read the signing key in {path}")
