#!/usr/bin/env python3
"""
web_clearance_lite.py — Zero-dependency MIT Python 3.10+ Passive HTTPS Header Checker (Lite Edition).

Checks 6 foundational OWASP HTTP response headers on any public https:// URL:
  1. Strict-Transport-Security (HSTS)
  2. Content-Security-Policy (CSP + script-src 'unsafe-inline' check)
  3. X-Content-Type-Options (nosniff)
  4. Referrer-Policy
  5. Permissions-Policy
  6. X-Frame-Options (or CSP frame-ancestors)

For the full 32-check offline repo scanner (5-gram anti-doorway similarity, secret/XSS sink scan,
320px/390px/1440px Playwright overflow, AI Fix Prompts & HTML Clearance Certificates),
see CCDEV Clearance Pro: https://audit.ccdev.uk/
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

VERSION = "1.0.0"
UA = f"WebClearanceLite/{VERSION} (+https://audit.ccdev.uk/)"


def evaluate_headers(headers: dict[str, str]) -> dict[str, Any]:
    """Evaluate 6 foundational OWASP HTTP response headers from a header mapping."""
    low = {str(k).strip().lower(): str(v).strip() for k, v in (headers or {}).items()}
    checks: list[dict[str, Any]] = []

    hsts = low.get("strict-transport-security", "")
    checks.append({
        "id": "HDR-01",
        "header": "Strict-Transport-Security",
        "ok": "max-age=" in hsts.lower(),
        "detail": hsts if hsts else "Missing Strict-Transport-Security header (recommend max-age=31536000; includeSubDomains)",
    })

    csp = low.get("content-security-policy", "")
    csp_low = csp.lower()
    has_unsafe_script = (
        "script-src" in csp_low
        and "'unsafe-inline'" in csp_low.split("script-src", 1)[1].split(";", 1)[0]
    )
    checks.append({
        "id": "HDR-02",
        "header": "Content-Security-Policy",
        "ok": bool(csp) and not has_unsafe_script,
        "detail": (
            "CSP present without script-src 'unsafe-inline'"
            if (csp and not has_unsafe_script)
            else ("CSP script-src permits 'unsafe-inline'" if csp else "Missing Content-Security-Policy header")
        ),
    })

    xcto = low.get("x-content-type-options", "")
    checks.append({
        "id": "HDR-03",
        "header": "X-Content-Type-Options",
        "ok": xcto.lower() == "nosniff",
        "detail": xcto if xcto else "Missing X-Content-Type-Options: nosniff",
    })

    refp = low.get("referrer-policy", "")
    checks.append({
        "id": "HDR-04",
        "header": "Referrer-Policy",
        "ok": bool(refp),
        "detail": refp if refp else "Missing Referrer-Policy (recommend strict-origin-when-cross-origin)",
    })

    permp = low.get("permissions-policy", "")
    checks.append({
        "id": "HDR-05",
        "header": "Permissions-Policy",
        "ok": bool(permp),
        "detail": permp if permp else "Missing Permissions-Policy (recommend camera=(), microphone=(), geolocation=())",
    })

    xfo = low.get("x-frame-options", "")
    has_frame_guard = bool(xfo) or ("frame-ancestors" in csp_low)
    checks.append({
        "id": "HDR-06",
        "header": "X-Frame-Options / frame-ancestors",
        "ok": has_frame_guard,
        "detail": (xfo or "CSP frame-ancestors configured") if has_frame_guard else "Missing clickjacking guard (X-Frame-Options or CSP frame-ancestors)",
    })

    passed = sum(1 for c in checks if c["ok"])
    score = int(round((passed / len(checks)) * 100))
    return {
        "tool": "web-clearance-lite",
        "version": VERSION,
        "passed": passed,
        "total": len(checks),
        "score": score,
        "verdict": "PASS" if passed == len(checks) else "NEEDS_HARDENING",
        "checks": checks,
    }


def check_live_url(url: str, timeout: int = 12) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(str(url or "").strip())
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("URL must be a clean public https:// origin without embedded credentials")
    if parsed.hostname.lower() in ("localhost", "127.0.0.1", "::1"):
        raise ValueError("Loopback hostnames are not permitted")
    req = urllib.request.Request(url.strip(), method="GET", headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            hdrs = {k.lower(): v for k, v in r.headers.items()}
            res = evaluate_headers(hdrs)
            res["url"] = url.strip()
            res["http_status"] = r.status
            return res
    except urllib.error.HTTPError as e:
        hdrs = {k.lower(): v for k, v in e.headers.items()}
        res = evaluate_headers(hdrs)
        res["url"] = url.strip()
        res["http_status"] = e.code
        return res


def run_self_test() -> int:
    good = evaluate_headers({
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        "X-Frame-Options": "DENY",
    })
    assert good["passed"] == 6 and good["verdict"] == "PASS", f"Expected 6/6 PASS, got {good}"

    bad = evaluate_headers({
        "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'",
    })
    assert bad["passed"] == 0 and bad["verdict"] == "NEEDS_HARDENING", f"Expected 0/6 fail, got {bad}"

    print("PASS: web-clearance-lite self-test (6/6 hardened PASS, 0/6 unhardened caught)")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="web-clearance-lite", description="MIT 6-Header Passive HTTPS Security Checker")
    ap.add_argument("--url", help="Public https:// URL to inspect passively")
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    ap.add_argument("--self-test", action="store_true", help="Run built-in deterministic header checks")
    args = ap.parse_args(argv)

    if args.self_test:
        return run_self_test()
    if not args.url:
        ap.error("Provide --url https://your-site.example or --self-test")
    rep = check_live_url(args.url)
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"RESULT: {rep['verdict']} ({rep['passed']}/{rep['total']} headers · HTTP {rep['http_status']})")
        for c in rep["checks"]:
            tag = "PASS" if c["ok"] else "FAIL"
            print(f"  [{tag}] {c['id']} {c['header']}: {c['detail']}")
        print("Need full 32-check offline CLI (5-gram anti-doorway SEO, secrets, AI Fix Prompts)? -> https://audit.ccdev.uk/")
    return 0 if rep["passed"] == rep["total"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
