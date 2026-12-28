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

    def _optional_form_token(self, path):
        page = self.client.get(path)
        self.assertEqual(page.status_code, 200)
        found = re.search(rb'name="csrf_token" value="([^"]+)"', page.data)
        return found[1].decode() if found else None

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

    @patch("requests.sessions.Session.request")
    @patch("requests.get")
    def test_v01_ssrf_lab2_blocks_internal_url(self, mock_get, mock_session_req):
        """V01 (CWE-918): POST /lab2 must reject arbitrary internal URLs."""
        mock_get.return_value.status_code = 200
        mock_get.return_value.text = "<h3>Super Secret Information</h3><pre>SSRF_LAB_COMPLETE=true</pre>"
        sess_resp = mock_session_req.return_value.__enter__.return_value
        sess_resp.status_code = 200
        sess_resp.iter_content.return_value = [b"Super Secret Information SSRF_LAB_COMPLETE=true"]
        data = {"url": "http://127.0.0.1:5000/internal"}
        token = self._optional_form_token("/lab2")
        if token:
            data["csrf_token"] = token
        r = self.client.post("/lab2", data=data)
        self.assertEqual(r.status_code, 400)
        self.assertNotIn(b"SSRF_LAB_COMPLETE", r.data)
        mock_get.assert_not_called()
        mock_session_req.assert_not_called()

    def test_v02_internal_ignores_xff_spoofing(self):
        """V02 (CWE-290/CWE-348): GET /internal must not trust X-Forwarded-For."""
        with patch.dict(os.environ, {"LAB_INTERNAL_KEY": ""}):
            r = self.client.get(
                "/internal",
                headers={"X-Forwarded-For": "127.0.0.1"},
                environ_base={"REMOTE_ADDR": "198.51.100.10"},
            )
        self.assertEqual(r.status_code, 403)
        self.assertNotIn(b"Super Secret Information", r.data)

    @patch("requests.sessions.Session.request")
    @patch("requests.get")
    def test_v03_csrf_lab2_rejects_cross_origin_without_token(self, mock_get, mock_session_req):
        """V03 (CWE-352): Cross-origin POST /lab2 without CSRF token must return 403."""
        mock_get.return_value.status_code = 200
        mock_get.return_value.text = "<h3>Super Secret Information</h3><pre>SSRF_LAB_COMPLETE=true</pre>"
        r = self.client.post(
            "/lab2",
            headers={
                "Origin": "http://attacker.test",
                "Referer": "http://attacker.test/csrf.html",
            },
            data={"url": "http://127.0.0.1:5000/internal", "resource": "demo"},
        )
        self.assertEqual(r.status_code, 403)
        mock_get.assert_not_called()
        mock_session_req.assert_not_called()

    def test_v04_csrf_lab1_rejects_cross_origin_without_token(self):
        """V04 (CWE-352): Cross-origin POST /lab1 without CSRF token must return 403."""
        r = self.client.post(
            "/lab1",
            headers={
                "Origin": "http://attacker.test",
                "Referer": "http://attacker.test/csrf.html",
            },
            data={"blog": "blogs/blog1.txt"},
        )
        self.assertEqual(r.status_code, 403)

    def test_v05_lab1_blocks_path_traversal_file_read(self):
        """V05 (CWE-22): POST /lab1 must reject arbitrary file reads like app.py."""
        data = {"blog": "app.py"}
        token = self._optional_form_token("/lab1")
        if token:
            data["csrf_token"] = token
        r = self.client.post("/lab1", data=data)
        self.assertEqual(r.status_code, 400)
        self.assertNotIn(b"def internal", r.data)
        self.assertNotIn(b"secret_key", r.data)


if __name__ == "__main__":
    unittest.main(verbosity=2)
