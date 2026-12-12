"""Unit tests for nas-sentinel/http_guard.py (pure functions, no network)."""
import unittest

from tests import conftest_path  # noqa: F401  (sys.path side effect)
import http_guard as g


class ParseHostHeaderTests(unittest.TestCase):
    def test_valid_forms(self):
        self.assertEqual(g.parse_host_header("127.0.0.1:8088"), ("127.0.0.1", 8088))
        self.assertEqual(g.parse_host_header("LOCALHOST"), ("localhost", None))
        self.assertEqual(g.parse_host_header("[::1]:8088"), ("::1", 8088))
        self.assertEqual(g.parse_host_header("localhost.:8088"), ("localhost", 8088))

    def test_malformed(self):
        for value in (None, "", "   ", "a b", "evil.com/x", "user@127.0.0.1",
                      "127.0.0.1:notaport", "127.0.0.1:99999", ":8088", "a\\b"):
            with self.subTest(value=value):
                self.assertIsNone(g.parse_host_header(value))


class AllowedHostnameTests(unittest.TestCase):
    def test_always_allowed(self):
        for name in ("127.0.0.1", "::1", "localhost", "192.168.1.50", "10.0.0.2", "fe80::1"):
            with self.subTest(name=name):
                self.assertTrue(g.is_allowed_hostname(name))

    def test_rebinding_names_refused(self):
        for name in ("attacker.example", "127.0.0.1.nip.io", "localhost.evil.com",
                     "7f000001.rbndr.us", ""):
            with self.subTest(name=name):
                self.assertFalse(g.is_allowed_hostname(name))

    def test_extra_allowlist(self):
        extra = g.parse_allowed_hosts(" Sentinel.LAN , ,nas-ui.home. ")
        self.assertEqual(extra, frozenset({"sentinel.lan", "nas-ui.home"}))
        self.assertTrue(g.is_allowed_hostname("sentinel.lan", extra))
        self.assertTrue(g.is_allowed_hostname("SENTINEL.LAN.", extra))
        self.assertFalse(g.is_allowed_hostname("other.lan", extra))

    def test_parse_allowed_hosts_accepts_list_and_empty(self):
        self.assertEqual(g.parse_allowed_hosts(None), frozenset())
        self.assertEqual(g.parse_allowed_hosts(""), frozenset())
        self.assertEqual(g.parse_allowed_hosts(["A.lan", "b.lan"]), frozenset({"a.lan", "b.lan"}))


class SameOriginTests(unittest.TestCase):
    def test_matching(self):
        self.assertTrue(g.is_same_origin("http://127.0.0.1:8088", "127.0.0.1:8088"))
        self.assertTrue(g.is_same_origin("http://LOCALHOST:8088", "localhost:8088"))
        self.assertTrue(g.is_same_origin("http://[::1]:8088", "[::1]:8088"))
        self.assertTrue(g.is_same_origin("http://127.0.0.1", "127.0.0.1:80"))
        self.assertTrue(g.is_same_origin("https://ui.lan", "ui.lan"))

    def test_mismatch(self):
        cases = [
            ("http://evil.example:8088", "127.0.0.1:8088"),
            ("http://127.0.0.1:3000", "127.0.0.1:8088"),
            ("http://localhost:8088", "127.0.0.1:8088"),
            ("null", "127.0.0.1:8088"),
            ("", "127.0.0.1:8088"),
            ("file://", "127.0.0.1:8088"),
            ("http://127.0.0.1:8088/path", "127.0.0.1:8088"),
            ("http://127.0.0.1:8088", "bad host"),
            ("http://127.0.0.1:bad", "127.0.0.1:8088"),
        ]
        for origin, host in cases:
            with self.subTest(origin=origin, host=host):
                self.assertFalse(g.is_same_origin(origin, host))


class CheckRequestTests(unittest.TestCase):
    H = "127.0.0.1:8088"

    def check(self, path="/", extra=(), **headers):
        hdrs = {k.replace("_", "-"): v for k, v in headers.items()}
        return g.check_request(path, hdrs, extra)

    def test_plain_loopback_request_allowed(self):
        self.assertTrue(self.check("/api/status", Host=self.H).ok)
        self.assertTrue(self.check("/", Host="localhost:8088").ok)

    def test_missing_host(self):
        r = self.check("/api/auth/local-token")
        self.assertEqual((r.ok, r.status, r.code), (False, 400, "bad_host"))

    def test_dns_rebinding_host_refused(self):
        r = self.check("/api/auth/local-token", Host="attacker.example:8088")
        self.assertEqual((r.ok, r.status, r.code), (False, 403, "host_not_allowed"))
        r = self.check("/", Host="attacker.example:8088")
        self.assertFalse(r.ok)

    def test_allowlisted_name(self):
        extra = frozenset({"sentinel.lan"})
        self.assertTrue(self.check("/api/status", extra=extra, Host="sentinel.lan:8088").ok)

    def test_cross_origin_refused(self):
        r = self.check("/api/setup/save", Host=self.H, Origin="http://evil.example")
        self.assertEqual((r.ok, r.code), (False, "cross_origin"))
        r = self.check("/api/setup/save", Host=self.H, Origin="null")
        self.assertEqual((r.ok, r.code), (False, "cross_origin"))

    def test_same_origin_allowed(self):
        self.assertTrue(self.check("/api/setup/save", Host=self.H, Origin="http://127.0.0.1:8088").ok)

    def test_sec_fetch_site_on_api(self):
        for site in ("cross-site", "same-site"):
            with self.subTest(site=site):
                r = self.check("/api/status", Host=self.H, Sec_Fetch_Site=site)
                self.assertEqual((r.ok, r.code), (False, "cross_site_fetch"))
        for site in ("same-origin", "none", "SAME-ORIGIN"):
            with self.subTest(site=site):
                self.assertTrue(self.check("/api/status", Host=self.H, Sec_Fetch_Site=site).ok)

    def test_cross_site_navigation_to_static_allowed(self):
        # A link from another site (e.g. README) to the dashboard must still open.
        self.assertTrue(self.check("/", Host=self.H, Sec_Fetch_Site="cross-site").ok)


class SecurityHeadersTests(unittest.TestCase):
    def test_required_headers_present(self):
        names = {k for k, _ in g.SECURITY_HEADERS}
        for required in ("Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options",
                         "Referrer-Policy"):
            self.assertIn(required, names)
        self.assertIn("frame-ancestors 'none'", g.CONTENT_SECURITY_POLICY)
        self.assertIn("connect-src 'self'", g.CONTENT_SECURITY_POLICY)


if __name__ == "__main__":
    unittest.main()
