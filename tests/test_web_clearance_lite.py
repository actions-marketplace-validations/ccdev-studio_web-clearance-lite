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

    def test_unsafe_inline_and_default_src_csp_rejected(self):
        for bad_csp in (
            "default-src 'self'; script-src 'self' 'unsafe-inline'",
            "default-src 'self' 'unsafe-inline'",
            "default-src 'self'; script-src 'self' 'unsafe-eval'",
            "img-src 'self'",
        ):
            rep = wcl.evaluate_headers({
                "Strict-Transport-Security": "max-age=31536000",
                "Content-Security-Policy": bad_csp,
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
                "X-Frame-Options": "DENY",
            })
            self.assertEqual(rep["passed"], 5, bad_csp)
            self.assertEqual(rep["verdict"], "NEEDS_HARDENING", bad_csp)

    def test_weak_hsts_referrer_and_frame_rejected(self):
        rep = wcl.evaluate_headers({
            "Strict-Transport-Security": "max-age=0",
            "Content-Security-Policy": "default-src 'self'; script-src 'self'; frame-ancestors *",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "unsafe-url",
            "Permissions-Policy": "camera=()",
            "X-Frame-Options": "ALLOWALL",
        })
        self.assertEqual(rep["passed"], 3)
        self.assertEqual(rep["verdict"], "NEEDS_HARDENING")

    def test_ssrf_and_non_https_rejected(self):
        for bad_url in (
            "https://127.0.0.1/",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/",
            "https://192.168.1.1/",
            "https://[::1]/",
            "https://[::ffff:127.0.0.1]/",
            "https://localhost.localdomain/",
            "https://internal.local/",
            "http://example.com/",
        ):
            with self.assertRaises(ValueError, msg=bad_url):
                wcl.check_live_url(bad_url)


if __name__ == "__main__":
    unittest.main()
