# coding: utf-8

import unittest

from metal_python.driver import Driver


class TestDriver(unittest.TestCase):
    """Test the Driver construction, especially the plaintext http guard."""

    def test_https_with_hmac_key(self):
        d = Driver("https://api.example.com/metal", None, "key")
        self.assertIsNotNone(d.client)

    def test_https_with_bearer(self):
        d = Driver("https://api.example.com/metal", "token", None)
        self.assertIsNotNone(d.client)

    def test_http_with_hmac_key_rejected(self):
        with self.assertRaises(ValueError):
            Driver("http://api.example.com/metal", None, "key")

    def test_http_with_bearer_rejected(self):
        with self.assertRaises(ValueError):
            Driver("http://api.example.com/metal", "token", None)

    def test_http_allowed_with_explicit_opt_in(self):
        d = Driver("http://api.example.com/metal", None, "key", allow_insecure=True)
        self.assertIsNotNone(d.client)

    def test_no_credentials_rejected(self):
        with self.assertRaises(RuntimeError):
            Driver("https://api.example.com/metal", None, None)


if __name__ == '__main__':
    unittest.main()
