import unittest
from unittest.mock import MagicMock
from lab_policy import valid_token, fetch_demo


class Policy(unittest.TestCase):
    def test_missing(self):
        self.assertFalse(valid_token(None, None))
        self.assertFalse(valid_token("", ""))

    def test_mismatch(self):
        self.assertFalse(valid_token("expected", "other"))
        self.assertFalse(valid_token("expected", "і"))

    def test_match(self):
        self.assertTrue(valid_token("expected", "expected"))

    def test_unknown_resource(self):
        client = MagicMock()
        with self.assertRaises(KeyError):
            fetch_demo("missing", client)
        client.get.assert_not_called()

    def test_success(self):
        client = MagicMock()
        response = client.get.return_value.__enter__.return_value
        response.status_code = 200
        response.iter_content.return_value = [b"first", b"second"]
        self.assertEqual(fetch_demo("demo", client), "firstsecond")
        client.get.assert_called_once_with("https://example.org/", allow_redirects=False,
                                           timeout=(2, 3), stream=True)
        self.assertFalse(client.trust_env)

    def test_redirect(self):
        client = MagicMock()
        client.get.return_value.__enter__.return_value.status_code = 302
        with self.assertRaises(ValueError):
            fetch_demo("demo", client)

    def test_size_limit(self):
        client = MagicMock()
        response = client.get.return_value.__enter__.return_value
        response.status_code = 200
        response.iter_content.return_value = [b"x" * 8192] * 9
        with self.assertRaises(ValueError):
            fetch_demo("demo", client)


if __name__ == "__main__":
    unittest.main(verbosity=2)
