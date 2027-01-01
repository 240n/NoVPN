"""No sockets or credentials are used by these transport tests."""
import http.client
import io
import os
import ssl
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "gui"))
import release_http as client


class Reply(io.BytesIO):
    def __init__(self, data=b"", status=200, **headers):
        super().__init__(data)
        self.status = status
        self.headers = headers

    def getheader(self, name, default=None):
        return self.headers.get(name, default)


class PublicHTTPS(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(client, "retry_at", 0))
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        self.connection = self.enterContext(patch.object(http.client, "HTTPSConnection"))
        self.request = self.connection.return_value.request
        self.respond = self.connection.return_value.getresponse
        self.api = "/repos/240n/NoVPN/releases/latest"
        self.path = "/240n/NoVPN/releases/download/v2.5.1/NoVPN-Linux.sh"
        self.redirect = "https://release-assets.githubusercontent.com/releases/sample?short-lived=test"

    def test_public_https_no_credentials_or_proxy_auth(self):
        self.respond.side_effect = [Reply(b'{"id":42}'), Reply(status=302, Location=self.redirect), Reply(b"file")]
        with patch.dict(os.environ, GH_TOKEN="unused", GITHUB_TOKEN="unused", GH_HOST="example.org"):
            self.assertEqual(client.metadata(self.api), {"id": 42})
            self.assertEqual(client.download(self.path, 4), b"file")
        self.assertEqual([c.args[0] for c in self.connection.call_args_list],
                         ["api.github.com", "github.com", "release-assets.githubusercontent.com"])
        for c in self.connection.call_args_list:
            self.assertTrue(c.kwargs["context"].check_hostname)
            self.assertEqual(c.kwargs["context"].verify_mode, ssl.CERT_REQUIRED)
            self.assertGreater(c.kwargs["timeout"], 0)
        for request in self.request.call_args_list:
            self.assertEqual(request.args[0], "GET")
            self.assertEqual(set(request.kwargs["headers"]), {"Accept", "Accept-Encoding", "User-Agent"})
            self.assertNotIn("unused", str(request))
        self.assertEqual(self.request.call_args.args[1], "/releases/sample?short-lived=test")
        self.assertEqual(self.connection.return_value.close.call_count, 3)

    def test_explicit_proxy_is_respected_on_each_hop_without_a_silent_fallback(self):
        self.respond.side_effect = [Reply(status=302, Location=self.redirect), Reply(b"file")]
        with patch.dict(os.environ, HTTPS_PROXY="http://localhost:3128", NO_PROXY="github.com"):
            self.assertEqual(client.download(self.path, 4), b"file")
        self.assertEqual([call.args for call in self.connection.call_args_list],
                         [("github.com",), ("localhost", 3128)])
        self.connection.return_value.set_tunnel.assert_called_once_with("release-assets.githubusercontent.com", port=443)
        self.connection.reset_mock()
        for proxy in ["http://user:unused@localhost:9", "socks5://localhost:8080", "http://localhost:bad"]:
            with patch.dict(os.environ, HTTPS_PROXY=proxy), self.assertRaisesRegex(ValueError, "прокси") as caught:
                client.metadata(self.api)
            self.assertNotIn("unused", str(caught.exception))
        self.connection.assert_not_called()

    def test_no_api_redirect_or_untrusted_asset_redirect(self):
        self.respond.return_value = Reply(status=302, Location=self.redirect)
        with self.assertRaises(ValueError):
            client.metadata(self.api)
        self.assertEqual(self.request.call_count, 1)
        for url in [None, "http://release-assets.githubusercontent.com/item", "file:///etc/passwd",
                    "https://release-assets.githubusercontent.com.attacker.invalid/item",
                    "https://example.org@objects.githubusercontent.com/item", "https://127.0.0.1/token",
                    "https://objects.githubusercontent.com:444/path", "https://objects.githubusercontent.com/#x",
                    "https://objects.githubusercontent.com/path\r\nX:test", "//objects.githubusercontent.com/path"]:
            self.respond.return_value = Reply(status=302, Location=url)
            self.request.reset_mock()
            with self.subTest(url=url), self.assertRaises(ValueError):
                client.download(self.path, 20)
            self.assertEqual(self.request.call_count, 1)

    def test_loop_and_maximum_read_size(self):
        self.respond.side_effect = [Reply(status=307, Location=self.redirect) for _ in range(4)]
        with self.assertRaisesRegex(ValueError, "перенаправлений"):
            client.download(self.path, 90)
        self.assertEqual(self.request.call_count, 4)
        self.respond.side_effect = None
        for reply in [
            Reply(b"aaaaa"), Reply(b"123", **{"Content-Length": "4"}),
            Reply(b"x", **{"Content-Length": "-1"}), Reply(b"x", **{"Content-Length": "300"}),
            Reply(b"abc", **{"Content-Encoding": "gzip"}),
        ]:
            self.respond.return_value = reply
            with self.assertRaises(ValueError):
                client.download(self.path, 4)
            self.assertTrue(reply.closed)
        self.respond.return_value = Reply(b"abcd", **{"Content-Length": "4"})
        self.assertEqual(client.download(self.path, 4), b"abcd")

    def test_malformed_metadata_and_deadline(self):
        for raw in (b"[]", b"not-json", b"\xff", b"[" * 5000, b" " * (client.MAX_METADATA + 1)):
            self.respond.return_value = Reply(raw)
            with self.assertRaises(ValueError):
                client.metadata(self.api)
        with self.assertRaises(TimeoutError):
            client._body(Reply(b"a"), 16, time.monotonic() - 1)

    def test_rate_limits_do_not_trigger_retry_loop(self):
        for status, headers in [(429, {"Retry-After": "90"}), (403, {"X-RateLimit-Remaining": "0",
                "X-RateLimit-Reset": str(int(time.time()) + 170)})]:
            client.retry_at = 0
            self.request.reset_mock()
            self.respond.return_value = Reply(status=status, **headers)
            for _ in range(2):
                with self.assertRaisesRegex(ValueError, "ограничил"):
                    client.metadata(self.api)
            self.assertEqual(self.request.call_count, 1)
            self.assertGreater(client.retry_at, time.monotonic() + 85)
            with patch.object(client.time, "monotonic", return_value=client.retry_at + 1):
                self.respond.return_value = Reply(b"{}")
                self.assertEqual(client.metadata(self.api), {})

    def test_no_secret_or_account_prompt_on_network_failure(self):
        for status in (401, 403, 404, 500, 503):
            self.respond.return_value = Reply(b"do-not-display", status)
            with self.assertRaises(ValueError) as caught:
                client.metadata(self.api)
            self.assertNotRegex(str(caught.exception), "do-not-display|Войдите|токен|аккаунт")
        for error in (OSError, TimeoutError, ssl.SSLError, http.client.HTTPException):
            self.respond.side_effect = error("do-not-display")
            with self.assertRaises(ValueError) as caught:
                client.download(self.path, 100)
            self.assertNotIn("do-not-display", str(caught.exception))
