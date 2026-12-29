import unittest
import web_clearance_lite as wcl


class TestWebClearanceLite(unittest.TestCase):
    def test_hardened_headers_pass_all_six(self):
        rep = wcl.evaluate_headers({
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
            "X-Frame-Options": "DENY",
        })
        self.assertEqual(rep["passed"], 6)
        self.assertEqual(rep["verdict"], "PASS")

    def test_unsafe_inline_csp_rejected(self):
        rep = wcl.evaluate_headers({
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=()",
            "X-Frame-Options": "DENY",
        })
        self.assertEqual(rep["passed"], 5)
        self.assertEqual(rep["verdict"], "NEEDS_HARDENING")

    def test_loopback_rejected(self):
        with self.assertRaises(ValueError):
            wcl.check_live_url("https://127.0.0.1/")
        with self.assertRaises(ValueError):
            wcl.check_live_url("http://example.com/")


if __name__ == "__main__":
    unittest.main()
