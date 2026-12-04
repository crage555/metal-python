# coding: utf-8

from __future__ import absolute_import

import os
import unittest

from unittest import mock

from metal_python.driver import Driver

URL = "https://api.example.com/metal"
HMAC_KEY = "test-key"


class TestProxyConfiguration(unittest.TestCase):

    def _proxy_of(self, env):
        with mock.patch.dict(os.environ, env, clear=True):
            d = Driver(URL, None, HMAC_KEY)
        return d.config.proxy

    def test_https_proxy_is_used(self):
        self.assertEqual(
            self._proxy_of({"HTTPS_PROXY": "http://proxy.example:3128"}),
            "http://proxy.example:3128")

    def test_no_proxy_set_blocks_proxy_for_exact_host(self):
        self.assertIsNone(self._proxy_of({
            "HTTPS_PROXY": "http://proxy.example:3128",
            "NO_PROXY": "api.example.com",
        }))

    def test_no_proxy_set_blocks_proxy_for_suffix_match(self):
        self.assertIsNone(self._proxy_of({
            "HTTPS_PROXY": "http://proxy.example:3128",
            "NO_PROXY": "example.com",
        }))

    def test_no_proxy_leading_dot_and_case_insensitive(self):
        self.assertIsNone(self._proxy_of({
            "HTTPS_PROXY": "http://proxy.example:3128",
            "NO_PROXY": ".Example.COM",
        }))

    def test_no_proxy_wildcard_blocks_proxy(self):
        self.assertIsNone(self._proxy_of({
            "HTTPS_PROXY": "http://proxy.example:3128",
            "NO_PROXY": "*",
        }))

    def test_no_proxy_entry_with_multiple_values(self):
        self.assertIsNone(self._proxy_of({
            "HTTPS_PROXY": "http://proxy.example:3128",
            "NO_PROXY": "localhost, api.example.com ,other.org",
        }))

    def test_non_matching_no_proxy_keeps_proxy(self):
        self.assertEqual(
            self._proxy_of({
                "HTTPS_PROXY": "http://proxy.example:3128",
                "NO_PROXY": "other.example",
            }),
            "http://proxy.example:3128")

    def test_no_proxy_entry_must_not_match_partial_host(self):
        self.assertEqual(
            self._proxy_of({
                "HTTPS_PROXY": "http://proxy.example:3128",
                "NO_PROXY": "xample.com",
            }),
            "http://proxy.example:3128")


class TestDebugRedaction(unittest.TestCase):

    def test_redact_headers_masks_sensitive_values(self):
        headers = {
            "Authorization": "Metal-Admin deadbeefsignature",
            "X-Data-Salt": "saltysecret",
            "X-Date": "2026-12-04T12:00:00Z",
        }
        redacted = Driver.redact_headers(headers)

        self.assertEqual(redacted["Authorization"], Driver.REDACTED_HEADER_VALUE)
        self.assertEqual(redacted["X-Data-Salt"], Driver.REDACTED_HEADER_VALUE)
        self.assertEqual(redacted["X-Date"], "2026-12-04T12:00:00Z")

    def test_redact_headers_does_not_mutate_input(self):
        headers = {"Authorization": "Metal-Admin secret"}
        Driver.redact_headers(headers)
        self.assertEqual(headers["Authorization"], "Metal-Admin secret")

    def test_redact_headers_tolerates_empty_input(self):
        self.assertEqual(Driver.redact_headers(None), {})
        self.assertEqual(Driver.redact_headers({}), {})

    def test_debug_env_does_not_enable_raw_httplib_debug(self):
        with mock.patch.dict(os.environ, {"DEBUG": "1"}, clear=True):
            d = Driver(URL, None, HMAC_KEY)
        self.assertFalse(d.config.debug)


if __name__ == '__main__':
    unittest.main()
