"""Offline Flask client checks. No external HTTP calls."""
import os
import re
import secrets
import unittest
from unittest.mock import patch
from app import app


class Routes(unittest.TestCase):
    def setUp(self):
        app.testing = True
        self.client = app.test_client()

    def form(self, path):
        page = self.client.get(path)
        self.assertEqual(page.status_code, 200)
        found = re.search(rb'name="csrf_token" value="([^"]+)"', page.data)
        self.assertIsNotNone(found, "missing form token")
        return found[1].decode()

    def test_health(self):
        self.assertEqual(self.client.get("/health").status_code, 200)

    def test_internal_default_closed(self):
        with patch.dict(os.environ, {"LAB_INTERNAL_KEY": ""}):
            self.assertEqual(self.client.get("/internal").status_code, 403)

    def test_internal_authorized(self):
        key = secrets.token_hex(32)
        with patch.dict(os.environ, {"LAB_INTERNAL_KEY": key}):
            response = self.client.get("/internal", headers={"X-Lab-Key": key})
            self.assertEqual(response.get_json(silent=True), {"status": "authorized"})

    def test_blog(self):
        token = self.form("/lab1")
        r = self.client.post("/lab1", data={"blog": "blogs/blog1.txt", "csrf_token": token})
        self.assertEqual(r.status_code, 200)

    @patch("requests.sessions.Session.request")
    def test_missing_token(self, http):
        r = self.client.post("/lab2", data={"resource": "demo"})
        self.assertEqual(r.status_code, 403)
        http.assert_not_called()

    @patch("requests.sessions.Session.request")
    def test_unknown_choice(self, http):
        token = self.form("/lab2")
        r = self.client.post("/lab2", data={"resource": "missing", "csrf_token": token})
        self.assertEqual(r.status_code, 400)
        http.assert_not_called()

    @patch("requests.sessions.Session.request")
    def test_demo(self, http):
        response = http.return_value.__enter__.return_value
        response.status_code = 200
        response.iter_content.return_value = [b"<b>demo</b>"]
        token = self.form("/lab2")
        r = self.client.post("/lab2", data={"resource": "demo", "csrf_token": token})
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"&lt;b&gt;demo&lt;/b&gt;", r.data)


if __name__ == "__main__":
    unittest.main(verbosity=2)
