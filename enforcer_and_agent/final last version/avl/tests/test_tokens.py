import base64
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta
from unittest import mock

from enforcer.tokens import MAX_TTL, check_token, issue_token, load_secret
from tests.helpers import IL

SECRET = b"a-secret-that-is-long-enough-for-testing"
NOW = datetime(2026, 12, 18, 12, 0, tzinfo=IL)


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def forge(claims, secret=SECRET):
    """A token built by hand, to test what the checker does with it."""
    import hashlib, hmac
    payload = b64(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode())
    signature = hmac.new(secret, payload.encode(), hashlib.sha256).digest()
    return payload + "." + b64(signature)


def good_claims(**changes):
    claims = {"sub": "gru", "jti": "abc", "iat": int(NOW.timestamp()), "exp": int(NOW.timestamp()) + 600, "aud": "avl-enforcer"}
    claims.update(changes)
    return claims


class IssueAndCheckTests(unittest.TestCase):
    def test_a_fresh_token_is_accepted(self):
        claims, problem = check_token(SECRET, issue_token(SECRET, "gru", NOW, 600), NOW)
        self.assertIsNone(problem)
        self.assertEqual(claims["sub"], "gru")

    def test_every_token_gets_its_own_id(self):
        a = check_token(SECRET, issue_token(SECRET, "gru", NOW, 600), NOW)[0]["jti"]
        b = check_token(SECRET, issue_token(SECRET, "gru", NOW, 600), NOW)[0]["jti"]
        self.assertNotEqual(a, b)

    def test_the_payload_is_readable_but_not_changeable(self):
        token = issue_token(SECRET, "gru", NOW, 600)
        payload, signature = token.split(".")
        readable = json.loads(base64.urlsafe_b64decode(payload + "=="))
        self.assertEqual(readable["sub"], "gru")                # anyone can read it
        readable["sub"] = "lucy"                                # ... and anyone can try to change it
        changed = b64(json.dumps(readable, sort_keys=True, separators=(",", ":")).encode())
        self.assertEqual(check_token(SECRET, changed + "." + signature, NOW), (None, "bad signature"))

    def test_the_token_does_not_carry_any_rights(self):
        claims = check_token(SECRET, issue_token(SECRET, "gru", NOW, 600), NOW)[0]
        self.assertEqual(set(claims), {"sub", "jti", "iat", "exp", "aud"})

    def test_wrong_secret_and_damaged_signature(self):
        token = issue_token(SECRET, "gru", NOW, 600)
        self.assertEqual(check_token(b"another-secret-another-secret-another", token, NOW)[1], "bad signature")
        payload, signature = token.split(".")
        flipped = ("A" if signature[0] != "A" else "B") + signature[1:]
        self.assertEqual(check_token(SECRET, payload + "." + flipped, NOW)[1], "bad signature")

    def test_expiry(self):
        token = issue_token(SECRET, "gru", NOW, 600)
        self.assertIsNone(check_token(SECRET, token, NOW + timedelta(seconds=599))[1])
        self.assertEqual(check_token(SECRET, token, NOW + timedelta(seconds=600))[1], "token expired")
        self.assertEqual(check_token(SECRET, token, NOW + timedelta(days=3))[1], "token expired")

    def test_a_token_from_the_future_is_rejected_but_a_few_seconds_of_clock_difference_are_fine(self):
        token = issue_token(SECRET, "gru", NOW, 600)
        self.assertIsNone(check_token(SECRET, token, NOW - timedelta(seconds=3))[1])
        self.assertEqual(check_token(SECRET, token, NOW - timedelta(minutes=10))[1], "token not valid yet")

    def test_the_issuer_refuses_absurd_lifetimes(self):
        for ttl in (0, -5, MAX_TTL + 1):
            with self.assertRaises(ValueError):
                issue_token(SECRET, "gru", NOW, ttl)

    def test_the_checker_refuses_absurd_lifetimes_even_if_the_signature_is_right(self):
        token = forge(good_claims(exp=int(NOW.timestamp()) + MAX_TTL + 1))
        self.assertEqual(check_token(SECRET, token, NOW), (None, "bad claims"))


class MalformedTokenTests(unittest.TestCase):
    def test_garbage_is_rejected_without_crashing(self):
        for token in (None, 5, [], "", ".", "abc", "a.b.c", "....", "!!!.???", "\u05d0.\u05d1", "a" * 100000):
            with self.subTest(token=str(token)[:20]):
                self.assertIsNone(check_token(SECRET, token, NOW)[0])

    def test_bad_claims_are_rejected(self):
        bad = [good_claims(sub=""), good_claims(sub=5), good_claims(jti=None), good_claims(iat="1"),
               good_claims(exp=True), good_claims(aud="somebody-else"), good_claims(aud=None)]
        for claims in bad:
            with self.subTest(claims=claims):
                self.assertEqual(check_token(SECRET, forge(claims), NOW), (None, "bad claims"))

    def test_missing_claims_are_rejected(self):
        for name in ("sub", "jti", "iat", "exp", "aud"):
            claims = good_claims()
            del claims[name]
            with self.subTest(missing=name):
                self.assertEqual(check_token(SECRET, forge(claims), NOW), (None, "bad claims"))

    def test_signed_but_not_an_object(self):
        import hashlib, hmac
        payload = b64(b"[1, 2, 3]")
        signature = b64(hmac.new(SECRET, payload.encode(), hashlib.sha256).digest())
        self.assertEqual(check_token(SECRET, payload + "." + signature, NOW), (None, "malformed token"))

    def test_there_is_no_none_algorithm_trick(self):
        header = b64(json.dumps({"alg": "none", "typ": "JWT"}).encode())
        payload = b64(json.dumps(good_claims(sub="lucy")).encode())
        for token in (header + "." + payload + ".", payload + ".", header + "." + payload):
            with self.subTest(token=token[:15]):
                self.assertIsNone(check_token(SECRET, token, NOW)[0])

    def test_extra_characters_in_the_encoding_are_rejected(self):
        token = issue_token(SECRET, "gru", NOW, 600)
        payload, signature = token.split(".")
        self.assertIsNone(check_token(SECRET, payload + "\n." + signature, NOW)[0])
        self.assertIsNone(check_token(SECRET, payload + "." + signature + "==", NOW)[0])


class SecretTests(unittest.TestCase):
    def test_the_key_is_created_once_and_then_reused(self):
        folder = tempfile.mkdtemp()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AVL_TOKEN_SECRET", None)
            first = load_secret(folder)
            second = load_secret(folder)
        self.assertEqual(first, second)
        self.assertGreaterEqual(len(first), 32)
        self.assertTrue(os.path.exists(os.path.join(folder, "token.key")))

    def test_a_secret_from_the_environment_wins_but_must_be_long(self):
        folder = tempfile.mkdtemp()
        with mock.patch.dict(os.environ, {"AVL_TOKEN_SECRET": "x" * 40}):
            self.assertEqual(load_secret(folder), b"x" * 40)
        with mock.patch.dict(os.environ, {"AVL_TOKEN_SECRET": "short"}):
            with self.assertRaises(SystemExit):
                load_secret(folder)


if __name__ == "__main__":
    unittest.main()
