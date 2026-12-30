#!/usr/bin/env python3
"""
web_clearance_lite.py — Zero-dependency MIT Python 3.10+ Passive HTTPS Header Checker (Lite Edition).

Checks 6 foundational OWASP HTTP response headers on any public https:// URL:
  1. Strict-Transport-Security (HSTS max-age >= 10886400)
  2. Content-Security-Policy (CSP script-src/default-src without 'unsafe-inline'/'unsafe-eval'/*/data:/http:)
  3. X-Content-Type-Options (nosniff)
  4. Referrer-Policy (safe policy; rejects unsafe-url)
  5. Permissions-Policy
  6. X-Frame-Options (DENY/SAMEORIGIN) or non-wildcard CSP frame-ancestors

For the full 32-check offline repo scanner (5-gram anti-doorway similarity, secret/XSS sink scan,
320px/390px/1440px Playwright overflow, AI Fix Prompts & HTML Clearance Certificates),
see CCDEV Clearance Pro: https://audit.ccdev.uk/
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

VERSION = "1.0.1"
UA = f"WebClearanceLite/{VERSION} (+https://audit.ccdev.uk/)"
SAFE_REFERRER_POLICIES = {
    "no-referrer",
    "same-origin",
    "origin",
    "strict-origin",
    "origin-when-cross-origin",
    "strict-origin-when-cross-origin",
}
BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa", ".localdomain")


def _parse_csp_directives(csp: str) -> dict[str, str]:
    directives: dict[str, str] = {}
    for part in str(csp or "").split(";"):
        seg = part.strip()
        if not seg:
            continue
        bits = seg.split(None, 1)
        name = bits[0].lower()
        val = bits[1].strip() if len(bits) > 1 else ""
        if name not in directives:
            directives[name] = val
    return directives


def evaluate_headers(headers: dict[str, str]) -> dict[str, Any]:
    """Evaluate 6 foundational OWASP HTTP response headers from a header mapping."""
    low = {str(k).strip().lower(): str(v).strip() for k, v in (headers or {}).items()}
    checks: list[dict[str, Any]] = []

    hsts = low.get("strict-transport-security", "")
    m_age = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
    hsts_age = int(m_age.group(1)) if m_age else -1
    hsts_ok = hsts_age >= 10886400
    checks.append({
        "id": "HDR-01",
        "header": "Strict-Transport-Security",
        "ok": hsts_ok,
        "detail": (
            hsts
            if hsts_ok
            else (
                f"HSTS max-age={hsts_age} is below 10886400s (recommend max-age=31536000; includeSubDomains)"
                if hsts
                else "Missing Strict-Transport-Security header (recommend max-age=31536000; includeSubDomains)"
            )
        ),
    })

    csp = low.get("content-security-policy", "")
    directives = _parse_csp_directives(csp)
    script_dir = directives.get("script-src") if "script-src" in directives else directives.get("default-src", "")
    script_tokens = [tok.lower() for tok in script_dir.split()] if script_dir else []
    bad_script_tokens = [
        tok for tok in script_tokens
        if tok in ("'unsafe-inline'", "'unsafe-eval'", "*", "data:", "http:") or tok.startswith("http://")
    ]
    csp_ok = bool(csp) and bool(script_tokens) and not bad_script_tokens
    if csp_ok:
        csp_detail = "CSP present with strict script execution policy"
    elif not csp:
        csp_detail = "Missing Content-Security-Policy header"
    elif not script_tokens:
        csp_detail = "CSP missing both script-src and default-src directives"
    else:
        csp_detail = f"CSP script policy permits unsafe token(s): {', '.join(sorted(set(bad_script_tokens)))}"
    checks.append({
        "id": "HDR-02",
        "header": "Content-Security-Policy",
        "ok": csp_ok,
        "detail": csp_detail,
    })

    xcto = low.get("x-content-type-options", "")
    checks.append({
        "id": "HDR-03",
        "header": "X-Content-Type-Options",
        "ok": xcto.lower() == "nosniff",
        "detail": xcto if xcto else "Missing X-Content-Type-Options: nosniff",
    })

    refp = low.get("referrer-policy", "")
    ref_tokens = [t.strip().lower() for t in refp.split(",") if t.strip()]
    eff_ref = ref_tokens[-1] if ref_tokens else ""
    ref_ok = bool(eff_ref) and ("unsafe-url" not in ref_tokens) and (eff_ref in SAFE_REFERRER_POLICIES)
    checks.append({
        "id": "HDR-04",
        "header": "Referrer-Policy",
        "ok": ref_ok,
        "detail": (
            refp
            if ref_ok
            else (
                f"Weak or unsafe Referrer-Policy: {refp}"
                if refp
                else "Missing Referrer-Policy (recommend strict-origin-when-cross-origin)"
            )
        ),
    })

    permp = low.get("permissions-policy", "")
    perm_ok = bool(permp) and ("=" in permp)
    checks.append({
        "id": "HDR-05",
        "header": "Permissions-Policy",
        "ok": perm_ok,
        "detail": permp if perm_ok else "Missing or malformed Permissions-Policy (recommend camera=(), microphone=(), geolocation=())",
    })

    xfo = low.get("x-frame-options", "")
    xfo_ok = xfo.strip().upper() in ("DENY", "SAMEORIGIN")
    fa_val = directives.get("frame-ancestors", "").strip()
    fa_tokens = [t.lower() for t in fa_val.split()] if fa_val else []
    fa_ok = bool(fa_tokens) and ("*" not in fa_tokens)
    has_frame_guard = xfo_ok or fa_ok
    if xfo_ok:
        frame_detail = xfo.strip().upper()
    elif fa_ok:
        frame_detail = f"CSP frame-ancestors {fa_val}"
    elif xfo or fa_val:
        frame_detail = f"Weak clickjacking guard ({xfo or ('frame-ancestors ' + fa_val)}); use DENY, SAMEORIGIN, or non-wildcard frame-ancestors"
    else:
        frame_detail = "Missing clickjacking guard (X-Frame-Options or CSP frame-ancestors)"
    checks.append({
        "id": "HDR-06",
        "header": "X-Frame-Options / frame-ancestors",
        "ok": has_frame_guard,
        "detail": frame_detail,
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


def _is_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_public_ip(ip_obj.ipv4_mapped)
    return bool(
        ip_obj.is_global
        and not ip_obj.is_private
        and not ip_obj.is_loopback
        and not ip_obj.is_link_local
        and not ip_obj.is_multicast
        and not ip_obj.is_reserved
        and not ip_obj.is_unspecified
    )


def _assert_public_host(hostname: str) -> None:
    host = str(hostname or "").strip().rstrip(".").lower()
    if not host or any(ch.isspace() or ord(ch) < 32 for ch in host):
        raise ValueError("Invalid target hostname")
    if host in ("localhost", "localhost.localdomain") or host.endswith(BLOCKED_HOST_SUFFIXES):
        raise ValueError("Local or internal hostnames are not permitted")
    raw_ip = host.strip("[]")
    try:
        ip_lit = ipaddress.ip_address(raw_ip)
    except ValueError:
        ip_lit = None
    if ip_lit is not None:
        if not _is_public_ip(ip_lit):
            raise ValueError(f"Non-public IP address is not permitted: {raw_ip}")
        return
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Unable to resolve target hostname: {host}") from exc
    if not infos:
        raise ValueError(f"No DNS records resolved for target hostname: {host}")
    for info in infos:
        addr = info[4][0].split("%", 1)[0]
        ip_obj = ipaddress.ip_address(addr)
        if not _is_public_ip(ip_obj):
            raise ValueError(f"Target hostname resolved to non-public IP: {addr}")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _validate_https_url(url: str) -> tuple[str, urllib.parse.ParseResult]:
    clean = str(url or "").strip()
    parsed = urllib.parse.urlparse(clean)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("URL must be a clean public https:// origin without embedded credentials")
    if parsed.port not in (None, 443):
        raise ValueError("Only standard HTTPS port 443 is permitted")
    _assert_public_host(parsed.hostname)
    return clean, parsed


def check_live_url(url: str, timeout: int = 12) -> dict[str, Any]:
    clean_url, parsed = _validate_https_url(url)
    orig_host = parsed.hostname.lower().rstrip(".")
    opener = urllib.request.build_opener(_NoRedirectHandler())
    current_url = clean_url
    for hop in range(2):
        req = urllib.request.Request(current_url, method="GET", headers={"User-Agent": UA})
        try:
            with opener.open(req, timeout=timeout) as r:
                hdrs = {k.lower(): v for k, v in r.headers.items()}
                res = evaluate_headers(hdrs)
                res["url"] = current_url
                res["http_status"] = r.status
                return res
        except urllib.error.HTTPError as e:
            hdrs = {k.lower(): v for k, v in e.headers.items()}
            if hop == 0 and e.code in (301, 302, 303, 307, 308) and hdrs.get("location"):
                next_url = urllib.parse.urljoin(current_url, hdrs["location"].strip())
                next_clean, next_parsed = _validate_https_url(next_url)
                if next_parsed.hostname.lower().rstrip(".") != orig_host:
                    raise ValueError("Cross-host redirects are blocked for SSRF safety")
                current_url = next_clean
                continue
            res = evaluate_headers(hdrs)
            res["url"] = current_url
            res["http_status"] = e.code
            return res
    raise ValueError("Too many redirects")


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
        "Strict-Transport-Security": "max-age=0",
        "Content-Security-Policy": "default-src 'self' 'unsafe-inline'; frame-ancestors *",
        "Referrer-Policy": "unsafe-url",
        "X-Frame-Options": "ALLOWALL",
    })
    assert bad["passed"] == 0 and bad["verdict"] == "NEEDS_HARDENING", f"Expected 0/6 fail, got {bad}"

    for blocked in (
        "https://127.0.0.1/",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/",
        "https://[::1]/",
        "https://[::ffff:127.0.0.1]/",
        "http://example.com/",
    ):
        try:
            _validate_https_url(blocked)
        except ValueError:
            pass
        else:
            raise AssertionError(f"SSRF URL was not blocked: {blocked}")

    print("PASS: web-clearance-lite self-test (6/6 hardened PASS, 0/6 weak/spoofed caught, 6/6 SSRF blocked)")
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
