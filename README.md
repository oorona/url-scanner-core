# url-scanner-core

Async Python library that decides whether a URL is a scam or phishing site.
It gathers independent evidence about the URL — reachability, DNS records,
WHOIS registration, the TLS certificate, optionally the rendered page — asks
Google Gemini to assess each piece on its own, then runs a final "decider"
prompt over all the step verdicts and returns a structured
`YES / NO` + `LOW / MEDIUM / HIGH` confidence + reason, plus an optional
JSON report for flagged URLs.

It is the engine behind the Discord URL-scanner bot and the `urlscanner`
module of the StaffAI dev-tools plugin; those projects vendor or depend on
this package.

## How it works

Each analysis step is one entry in `analysis_pipeline_config.yaml`: a data
source method on `AsyncURLAnalyzer`, a prompt file, a scope (`domain` or
`url`) and the execution modes it runs in. The pipeline is data-driven, so
adding a check means adding a method and a prompt, not rewiring code.

| Step | Evidence collected | Assessed by |
|---|---|---|
| `reachability_check` | HTTP status, redirects, final URL (aiohttp) | – (data only) |
| `url_string_assessment` | The raw URL string (lookalike domains, suspicious paths) | Gemini |
| `dns_records_assessment` | A / AAAA / MX / NS / CNAME / TXT via dnspython against 8.8.8.8 and 1.1.1.1 | Gemini |
| `whois_info_assessment` | Registrar, creation/expiry dates, registrant country (python-whois) | Gemini |
| `ssl_certificate_assessment` | Issuer, subject, validity window, SANs, hostname-match flag (cryptography) | Gemini |
| `page_content_assessment` | Title, forms, password fields, external links from a headless Chromium render (Playwright, off by default) | Gemini |
| final decider | All step verdicts | Gemini, structured JSON schema |

Key behaviours:

- **Two analysis modes.** `domain` runs only domain-scoped checks (cheap,
  cacheable); `full_url` adds the URL-string and page-content steps.
- **Shared-hosting awareness.** A curated list (`github.io`, `blogspot.com`,
  `vercel.app`, `sharepoint.com`, S3/GCS buckets, …) stops the reputation of
  a hosting provider's domain from being credited to whatever is hosted
  under it.
- **Per-step Redis caching.** Domain-scoped step results are cached in Redis
  (when a client is supplied) so repeated URLs on the same domain don't
  re-query WHOIS/DNS or re-spend LLM tokens.
- **Structured LLM output.** Every Gemini call uses a JSON response schema
  (`scam`, `confidence`, `reason`; the decider uses `overall_*`), with
  required-key validation and per-step error capture so one failing step
  never sinks the verdict.
- **Attachment report.** For URLs judged scam, `get_report()` renders a
  full JSON dossier (timings, every step's evidence and verdict) ready to
  post as a file in chat.
- `GeminiURLScanner` is an async-context-manager facade:
  `async with GeminiURLScanner() as s: result = await s.scan(url)`.

## Tech stack

Python 3.10+, `google-genai`, `aiohttp`, `dnspython`, `python-whois`,
`cryptography`, `tldextract`, `playwright`, `redis` (asyncio), `pyyaml`.
Packaged with hatchling; ~1,000 lines plus seven prompt files.

## Docs

- [Installation & usage](docs/INSTALLATION.md)
- [Architecture](docs/ARCHITECTURE.md)
