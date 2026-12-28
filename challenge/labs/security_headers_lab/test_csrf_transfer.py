"""Offline regression tests for state-changing CSRF on security_headers_lab (V04, CWE-352)."""
import re
import unittest
from app import app, USERS, TRANSACTIONS


class CsrfTransferTests(unittest.TestCase):
    def setUp(self):
        app.testing = True
        USERS["john_doe"]["balance"] = 25000.00
        USERS["jane_smith"]["balance"] = 15000.00
        TRANSACTIONS.clear()
        self.client = app.test_client()

    def _optional_csrf(self, path):
        page = self.client.get(path)
        self.assertEqual(page.status_code, 200)
        found = re.search(rb'name="csrf_token" value="([^"]+)"', page.data)
        return found[1].decode() if found else None

    def _login(self):
        data = {"username": "john_doe", "password": "password123"}
        tok = self._optional_csrf("/login")
        if tok:
            data["csrf_token"] = tok
        r = self.client.post("/login", data=data, follow_redirects=False)
        self.assertIn(r.status_code, (302, 303))

    def test_v04_csrf_transfer_rejects_cross_origin_and_preserves_balance(self):
        """V04 (CWE-352): Cross-origin POST /transfer without CSRF token must return 403 and keep balance."""
        self._login()
        r = self.client.post(
            "/transfer",
            headers={
                "Origin": "http://127.0.0.1:8001",
                "Referer": "http://127.0.0.1:8001/attacker_v04.html",
            },
            data={
                "amount": "5000",
                "recipient": "attacker_account",
                "description": "forged_csrf",
            },
        )
        self.assertEqual(r.status_code, 403)
        self.assertEqual(USERS["john_doe"]["balance"], 25000.00)
        self.assertEqual(len(TRANSACTIONS), 0)

    def test_transfer_with_valid_csrf_token_succeeds(self):
        """Legitimate same-origin POST /transfer with valid CSRF token updates balance."""
        self._login()
        tok = self._optional_csrf("/transfer")
        self.assertIsNotNone(tok, "missing csrf_token on /transfer form")
        r = self.client.post(
            "/transfer",
            headers={"Origin": "http://localhost"},
            data={
                "amount": "100",
                "recipient": "alice",
                "description": "legit_payment",
                "csrf_token": tok,
            },
        )
        self.assertEqual(r.status_code, 200)
        self.assertEqual(USERS["john_doe"]["balance"], 24900.00)
        self.assertEqual(len(TRANSACTIONS), 1)

    def test_login_rejects_missing_csrf_token(self):
        """POST /login without CSRF token must be rejected with 403."""
        r = self.client.post(
            "/login",
            data={"username": "john_doe", "password": "password123"},
        )
        self.assertEqual(r.status_code, 403)


if __name__ == "__main__":
    unittest.main(verbosity=2)
