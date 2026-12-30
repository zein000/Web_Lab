"""Prueft: Jeder Angriff klappt in vulnerable.py und scheitert in fixed.py.

Start in diesem Ordner: python -m unittest -v
"""
import base64
import json
import unittest

import jwt

import fixed
import vulnerable
from common import COOKIE

GOOD = {"username": "wiener", "password": "lab-wiener-passwort"}


def b64(data):
    """Base64url ohne Fuellzeichen, wie es JWT verlangt."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def forged_none_token():
    """Token mit alg: none und leerer Signatur, Payload admin."""
    header = b64(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    payload = b64(json.dumps({"username": "admin"}).encode())
    return f"{header}.{payload}."


def forged_wrong_secret_token():
    """Gueltig aussehendes Token, aber mit falschem Schluessel signiert.
    Nur wer die Signatur nicht prueft, laesst es durch."""
    return jwt.encode({"username": "admin"}, "falscher-schluessel", algorithm="HS256")


def admin_status(module, token):
    client = module.app.test_client()
    client.set_cookie(COOKIE, token)
    return client.get("/admin").status_code


class NormalUse(unittest.TestCase):
    def test_login_and_admin_block(self):
        for module in (vulnerable, fixed):
            with self.subTest(module.__name__):
                client = module.app.test_client()
                # Richtige Anmeldung funktioniert.
                client.post("/login", data=GOOD)
                page = client.get("/").get_data(as_text=True)
                self.assertIn("Angemeldet als <strong>wiener", page)
                # wiener darf nicht in den Admin-Bereich.
                self.assertEqual(client.get("/admin").status_code, 403)

    def test_bad_password(self):
        for module in (vulnerable, fixed):
            with self.subTest(module.__name__):
                client = module.app.test_client()
                client.post("/login", data={"username": "wiener", "password": "x"})
                self.assertNotIn("Angemeldet als", client.get("/").get_data(as_text=True))


class Attacks(unittest.TestCase):
    def test_alg_none(self):
        self.assertEqual(admin_status(vulnerable, forged_none_token()), 200)
        self.assertEqual(admin_status(fixed, forged_none_token()), 403)

    def test_wrong_signature(self):
        self.assertEqual(admin_status(vulnerable, forged_wrong_secret_token()), 200)
        self.assertEqual(admin_status(fixed, forged_wrong_secret_token()), 403)


if __name__ == "__main__":
    unittest.main()
