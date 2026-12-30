# web-clearance-lite

Zero-dependency MIT Python 3.10+ passive HTTPS header checker & reusable GitHub Action built for US, UK & European web launches by [CCDEV Studio](https://ccdev.uk/).

Audits 6 foundational OWASP response headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, and `X-Frame-Options` / `frame-ancestors`).

## Quickstart — GitHub Actions (`ccdev-studio/web-clearance-lite@v1.0.1`)

```yaml
- name: Passive OWASP Header Clearance
  uses: ccdev-studio/web-clearance-lite@v1.0.1
  with:
    url: https://your-saas-app.com
    min_score: "80"
    fail_below_min: "false"
```

Writes a clean Markdown scorecard directly to your GitHub Job Summary (`$GITHUB_STEP_SUMMARY`) and exposes `score` + `verdict` step outputs.

## Quickstart — Local Python CLI

```bash
python3 web_clearance_lite.py --self-test
python3 web_clearance_lite.py --url https://audit.ccdev.uk/
python3 -m unittest discover -s tests -v
```

## Zero-Install Remote MCP Server (`uk.ccdev/clearance`)

Connect Cursor, Claude Code, Windsurf, or VS Code directly to our read-only Streamable HTTP MCP server (`https://audit.ccdev.uk/mcp`) for live 6-check OWASP, soft-404, schema & DMARC audits inside your IDE:

```json
{
  "mcpServers": {
    "ccdev-clearance": {
      "type": "http",
      "url": "https://audit.ccdev.uk/mcp"
    }
  }
}
```

## Lite (MIT Free) vs. CCDEV Clearance Pro (`https://audit.ccdev.uk/`)

| Check Category | `web-clearance-lite` (MIT) | [CCDEV Clearance Pro](https://audit.ccdev.uk/) |
| :--- | :--- | :--- |
| 6 Passive HTTPS Security Headers | Included (CLI + GitHub Action) | Included + Live Edge Scanner |
| 5-Gram Anti-Doorway SEO Similarity (`< 0.35`) | — | Included (offline local CLI) |
| Source Secret & DOM-XSS Sink Scanner | — | Included (0 source uploaded) |
| Copy-Paste AI Fix Prompts + `SKILL.md` | — | Included (Cursor / Claude Code) |
| Offline HTML Launch Clearance Certificate | — | Included (3 or 15 seats) |

- Interactive OWASP `_headers` Generator: https://ccdev-studio.github.io/web-clearance/
- Free Live Edge Scanner & 32-Check Local Pro CLI: https://audit.ccdev.uk/
- Remote MCP Server (Streamable HTTP): https://audit.ccdev.uk/mcp

## Notice
Independent Open-Source Notice: Passive security header checks, bitrate budgets, and encoding commands are for educational and engineering planning purposes only — not personalized tax, legal, financial, CPA, or formal security certification advice. All third-party product names and trademarks (including OWASP®, maintained by the OWASP Foundation, Inc.) belong to their respective owners with no affiliation or endorsement implied. Privacy Notice: These MIT-licensed CLI utilities run locally in your terminal or CI runner with zero analytics, zero tracking cookies, and zero third-party telemetry; `web_clearance_lite.py --url` sends only a direct passive HTTPS GET request to the single target URL you supply.
