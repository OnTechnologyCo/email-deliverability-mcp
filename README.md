# Email Deliverability, SPF/DKIM/DMARC & Spam Compliance MCP Server

A **100% offline, zero-dependency, zero-network** Model Context Protocol (MCP) server for auditing email deliverability and Google/Yahoo bulk-sender compliance directly inside Claude, Cursor, Windsurf, or CI pipelines.

## Why 100% Offline?
- **Zero external network calls** — safe for air-gapped CI, internal DNS zone files, and private `.eml` headers.
- **Zero npm dependencies** — pure Node.js (`>=18.0.0`), instant cold start, auditable single-file implementation (`server.mjs`).

## Tools Included (5)
1. **`audit_spf_record`** — Validates RFC 7208 SPF TXT records, counts DNS-querying mechanisms against the strict 10-lookup `PermError` limit, flags `+all`, `?all`, deprecated `ptr`, duplicates, and >255-char chunking.
2. **`audit_dmarc_record`** — Validates RFC 7489 DMARC records (`v=DMARC1`, `p`, `sp`, `pct`, `rua`/`ruf`, `adkim`/`aspf`), Google/Yahoo bulk-sender compliance, and BIMI eligibility.
3. **`audit_dkim_record`** — Validates RFC 6376 DKIM records (`v=DKIM1`, `k=rsa|ed25519`, `t=y` test mode, revoked keys) and decodes Base64 public keys to estimate RSA key bit size (`512` / `1024` / `2048` / `4096`-bit).
4. **`audit_email_headers`** — Parses raw RFC 5322 email headers (`.eml` / Gmail Show Original) for `From`/`Return-Path` SPF alignment, `DKIM-Signature`, `Authentication-Results` failures, relay hops, and RFC 8058 One-Click `List-Unsubscribe-Post`.
5. **`audit_email_spam_compliance`** — Scores subject lines and HTML/text bodies for spam trigger phrases, ALL-CAPS shouting, URL shorteners (`bit.ly`, `tinyurl.com`), image-to-text ratio, and CAN-SPAM / GDPR unsubscribe & postal address rules.

## Quick Start (Claude Desktop / Cursor / Windsurf)

```json
{
  "mcpServers": {
    "email-deliverability": {
      "command": "npx",
      "args": ["-y", "github:OnTechnologyCo/email-deliverability-mcp"]
    }
  }
}
```

Or run locally:
```bash
git clone https://github.com/OnTechnologyCo/email-deliverability-mcp.git
cd email-deliverability-mcp
npm test
npm start
```

## Live Data & B2B Intelligence Companion APIs
Need live SaaS domain enrichment, tech-stack intel, or market feeds? Explore our Pay-Per-Event API Actors on Apify Store:
- [OnTechnologyCo Apify Store Actors](https://apify.com/billionman)

## License
MIT © OnTechnologyCo
