"""
End-to-end tests: real MonitorHTTPHandler on an ephemeral loopback port.

The app is copied into a temp dir before import so server.py's import-time
side effects (data/ dir, api_token.txt) never touch the working tree.
"""
import http.client
import importlib
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

REPO_APP_DIR = Path(__file__).resolve().parents[1] / "nas-sentinel"
TEST_TOKEN = "test-token-for-request-guard-0123456789abcdef"
GUARD_CODES = {"bad_host", "host_not_allowed", "cross_origin", "cross_site_fetch"}


class ServerRequestGuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="nas-sentinel-test-")
        app_dir = Path(cls._tmp.name) / "nas-sentinel"
        shutil.copytree(
            REPO_APP_DIR, app_dir,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        # Drop any live (gitignored) runtime data copied from a developer checkout.
        for f in (app_dir / "data").iterdir():
            if ".example." not in f.name:
                f.unlink() if f.is_file() else shutil.rmtree(f)

        cls._env = mock.patch.dict(os.environ, {"API_TOKEN": TEST_TOKEN})
        cls._env.start()
        os.environ.pop("MONITOR_ALLOWED_HOSTS", None)

        cls._saved_modules = {m: sys.modules.pop(m) for m in ("server", "http_guard", "cloudflare_intel")
                              if m in sys.modules}
        sys.path.insert(0, str(app_dir))
        try:
            cls.server_mod = importlib.import_module("server")
        finally:
            sys.path.remove(str(app_dir))

        cls.httpd = cls.server_mod.ThreadingHTTPServer(("127.0.0.1", 0), cls.server_mod.MonitorHTTPHandler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls._env.stop()
        for m in ("server", "http_guard", "cloudflare_intel"):
            sys.modules.pop(m, None)
        sys.modules.update(cls._saved_modules)
        cls._tmp.cleanup()

    # -- helpers ---------------------------------------------------------
    def request(self, method, path, host="default", headers=None, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            if host == "default":
                host = f"127.0.0.1:{self.port}"
            if host is not None:
                conn.putheader("Host", host)
            for k, v in (headers or {}).items():
                conn.putheader(k, v)
            data = json.dumps(body).encode() if body is not None else None
            if data is not None:
                conn.putheader("Content-Type", "application/json")
                conn.putheader("Content-Length", str(len(data)))
            conn.endheaders(data)
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, raw
        finally:
            conn.close()

    @staticmethod
    def as_json(raw):
        try:
            return json.loads(raw.decode("utf-8"))
        except ValueError:
            return {}

    def assertRefused(self, status, raw, expected_status, expected_code):
        self.assertEqual(status, expected_status)
        self.assertEqual(self.as_json(raw).get("error_code"), expected_code)
        self.assertNotIn(TEST_TOKEN.encode(), raw)

    # -- DNS rebinding / local-token -------------------------------------
    def test_local_token_from_loopback_host(self):
        for host in (f"127.0.0.1:{self.port}", f"localhost:{self.port}"):
            with self.subTest(host=host):
                status, _, raw = self.request("GET", "/api/auth/local-token", host=host,
                                              headers={"Sec-Fetch-Site": "same-origin"})
                self.assertEqual(status, 200)
                self.assertEqual(self.as_json(raw).get("api_token"), TEST_TOKEN)

    def test_local_token_refused_under_dns_rebinding(self):
        # Browser on rebinding page: TCP peer is loopback, but Host/Origin are the attacker's.
        status, _, raw = self.request(
            "GET", "/api/auth/local-token", host=f"attacker.example:{self.port}",
            headers={"Origin": f"http://attacker.example:{self.port}", "Sec-Fetch-Site": "same-origin"},
        )
        self.assertRefused(status, raw, 403, "host_not_allowed")

    def test_local_token_refused_cross_origin_fetch(self):
        status, _, raw = self.request("GET", "/api/auth/local-token",
                                      headers={"Origin": "http://evil.example"})
        self.assertRefused(status, raw, 403, "cross_origin")
        status, _, raw = self.request("GET", "/api/auth/local-token",
                                      headers={"Sec-Fetch-Site": "cross-site"})
        self.assertRefused(status, raw, 403, "cross_site_fetch")

    def test_missing_host_refused(self):
        status, _, raw = self.request("GET", "/api/auth/local-token", host=None)
        self.assertRefused(status, raw, 400, "bad_host")

    # -- Authenticated API still subject to guard ---------------------------
    def test_authorized_api_with_bad_host_refused(self):
        status, _, raw = self.request("GET", "/api/status", host="attacker.example",
                                      headers={"Authorization": f"Bearer {TEST_TOKEN}"})
        self.assertRefused(status, raw, 403, "host_not_allowed")

    def test_authorized_api_same_origin_passes(self):
        status, _, raw = self.request(
            "GET", "/api/status",
            headers={"Authorization": f"Bearer {TEST_TOKEN}",
                     "Origin": f"http://127.0.0.1:{self.port}", "Sec-Fetch-Site": "same-origin"},
        )
        self.assertEqual(status, 200)
        self.assertTrue(self.as_json(raw).get("ok"))

    def test_status_reports_release_version(self):
        status, _, raw = self.request("GET", "/api/status",
                                      headers={"Authorization": f"Bearer {TEST_TOKEN}"})
        self.assertEqual(status, 200)
        self.assertEqual(self.as_json(raw).get("version"), self.server_mod.__version__)

    def test_post_cross_origin_refused_before_handler(self):
        status, _, raw = self.request(
            "POST", "/api/setup/skip-offline",
            headers={"Authorization": f"Bearer {TEST_TOKEN}", "Origin": "null"},
            body={},
        )
        self.assertRefused(status, raw, 403, "cross_origin")
        self.assertFalse(self.server_mod.STATE.config.get("offline_mode"))

    def test_unauthenticated_api_still_401_after_guard(self):
        status, _, raw = self.request("GET", "/api/status")
        self.assertEqual(status, 401)
        self.assertNotIn(self.as_json(raw).get("error_code"), GUARD_CODES)

    def test_allowlisted_hostname_via_env(self):
        with mock.patch.dict(os.environ, {"MONITOR_ALLOWED_HOSTS": "sentinel.lan"}):
            status, _, _ = self.request("GET", "/api/status", host=f"sentinel.lan:{self.port}",
                                        headers={"Authorization": f"Bearer {TEST_TOKEN}"})
        self.assertEqual(status, 200)
        status, _, raw = self.request("GET", "/api/status", host=f"sentinel.lan:{self.port}",
                                      headers={"Authorization": f"Bearer {TEST_TOKEN}"})
        self.assertRefused(status, raw, 403, "host_not_allowed")

    # -- Static files & headers -------------------------------------------
    def test_static_index_served_with_security_headers(self):
        status, headers, raw = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"<html", raw.lower())
        self.assertIn("frame-ancestors 'none'", headers.get("content-security-policy", ""))
        self.assertEqual(headers.get("x-frame-options"), "DENY")
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(headers.get("referrer-policy"), "no-referrer")

    def test_theme_init_script_served_as_javascript(self):
        status, headers, raw = self.request("GET", "/theme-init.js")
        self.assertEqual(status, 200)
        self.assertIn("javascript", headers.get("content-type", ""))
        self.assertIn(b"data-theme", raw)

    def test_cross_site_navigation_to_dashboard_allowed(self):
        status, _, _ = self.request("GET", "/", headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(status, 200)

    def test_static_with_rebinding_host_refused(self):
        status, _, raw = self.request("GET", "/app.js", host="attacker.example")
        self.assertRefused(status, raw, 403, "host_not_allowed")

    def test_json_and_error_responses_carry_headers(self):
        _, headers, _ = self.request("GET", "/api/status")
        self.assertEqual(headers.get("x-frame-options"), "DENY")
        _, headers, _ = self.request("GET", "/does-not-exist")
        self.assertEqual(headers.get("x-frame-options"), "DENY")
        # nosniff must not be duplicated after moving it to end_headers().
        _, headers, _ = self.request("GET", "/api/auth/status")
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")

    def test_head_requests_guarded(self):
        status, headers, _ = self.request("HEAD", "/")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("x-frame-options"), "DENY")
        status, _, _ = self.request("HEAD", "/", host="attacker.example")
        self.assertEqual(status, 403)
        status, _, _ = self.request("HEAD", "/api/status")
        self.assertEqual(status, 405)


if __name__ == "__main__":
    unittest.main()
