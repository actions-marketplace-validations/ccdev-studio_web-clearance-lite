# web-clearance-lite

Zero-dependency MIT Python 3.10+ passive HTTPS header checker built for US, UK & European web launches by [CCDEV Studio](https://ccdev.uk/).

Audits 6 foundational OWASP response headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, and `X-Frame-Options` / `frame-ancestors`).

```bash
python3 web_clearance_lite.py --self-test
python3 web_clearance_lite.py --url https://audit.ccdev.uk/
python3 -m unittest discover -s tests -v
```

## Lite (MIT Free) vs. CCDEV Clearance Pro (`https://audit.ccdev.uk/`)

| Check Category | `web-clearance-lite` (MIT) | [CCDEV Clearance Pro](https://audit.ccdev.uk/) |
| :--- | :--- | :--- |
| 6 Passive HTTPS Security Headers | Included | Included + Live Edge Scanner |
| 5-Gram Anti-Doorway SEO Similarity (`< 0.35`) | — | Included (offline local CLI) |
| Source Secret & DOM-XSS Sink Scanner | — | Included (0 source uploaded) |
| Copy-Paste AI Fix Prompts + `SKILL.md` | — | Included (Cursor / Claude Code) |
| Offline HTML Launch Clearance Certificate | — | Included (3 or 15 seats) |

- Interactive OWASP `_headers` Generator: https://ccdev-studio.github.io/web-clearance/
- Free Live Edge Scanner & 32-Check Local Pro CLI: https://audit.ccdev.uk/

## Notice
Independent Open-Source Notice: Bitrate budgets, encoding commands, and pricing benchmarks are for educational and planning purposes only — not personalized tax, legal, financial, CPA, or formal certification advice. All third-party product names and trademarks belong to their respective owners with no affiliation or endorsement implied. Privacy Notice: This static reference tool runs 100% locally in your browser with zero tracking cookies and transmits zero form or analytics data.
