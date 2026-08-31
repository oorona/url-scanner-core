# Architecture

```
GeminiURLScanner (scanner.py) — facade, env fallbacks, async context manager
        │
        ▼
AsyncURLAnalyzer (url_analyzer.py)
        │  get_holistic_url_assessment(url)
        ├── _parse_url_components → tldextract → registered domain, shared-hosting flag
        ├── for each enabled step in analysis_pipeline_config.yaml (filtered by mode):
        │       Redis cache hit?  ──yes──▶ reuse step result
        │            │ no
        │       data_source_method(url_info)      → evidence dict
        │       _call_llm(step prompt, evidence)  → {scam, confidence, reason}
        │       Redis setex (domain-scoped steps)
        ├── _call_llm(final_decider, all step verdicts) → {overall_is_scam, overall_confidence, overall_reason}
        └── assessment dict → generate_full_analysis_report_for_attachment (if YES)
```

## Files

| Path | Role |
|---|---|
| `scanner.py` | `GeminiURLScanner`: thin wrapper; `scan`, `get_report`, `close`, `__aenter__/__aexit__`. |
| `url_analyzer.py` | Everything else: config/prompt loading, URL parsing, the six evidence collectors, `_call_llm`, orchestration, caching, report. |
| `analysis_pipeline_config.yaml` | `llm_settings`, `shared_hosting_domains`, `playwright_settings`, ordered `analysis_steps`, `final_assessment_llm`. |
| `prompts/*.txt` | One system prompt per step plus `default_step_system_prompt.txt` and the decider prompt. Loaded once at init, relative to the YAML's directory. |

## Evidence collectors

| Method | Library | Notes |
|---|---|---|
| `check_url_reachability` | aiohttp | Desktop Chrome UA, follows redirects, records final URL and status. |
| `check_dns_records` | dnspython async resolver | Nameservers pinned to 8.8.8.8 / 1.1.1.1. `NXDOMAIN` propagates; `NoAnswer` → `[]`; timeout → sentinel string. |
| `check_whois_information` | python-whois (run in executor) | Normalises list/scalar date fields. |
| `check_ssl_certificate` | `ssl` + cryptography | Connects on 443, parses issuer, subject, CN, SANs and validity window; sets `hostname_match` if the host matches the CN or a SAN (wildcards included). |
| `extract_page_elements` | Playwright Chromium | Only when `playwright_settings.enable_assessment_step` is true; also used for the scam report when `enable_for_final_report_if_scam`. |
| `_get_raw_url_for_llm` | – | Passes the URL string itself as evidence. |

## LLM calls

`_call_llm(system_prompt, user_prompt, step_name)` uses `google-genai` with
`response_mime_type=application/json` and an explicit `response_schema`
(enum-constrained `YES/NO` and `LOW/MEDIUM/HIGH`). Missing required keys or
JSON errors are returned as `{"error": ...}` on that step, and the decider
sees the error text as part of its input.

## Caching

Cache key: `urlscan:domain_step_cache:<registered_domain>:<step_name>`; value: the step's JSON result;
TTL 3 days via `setex`. Only steps with `scope: domain` are cached, so
URL-specific evidence (page content, URL string) is always fresh.

## Modes

- `domain` — reachability, DNS, WHOIS, SSL. Cheap and mostly cached.
- `full_url` — the above plus `url_string_assessment` and (if enabled)
  `page_content_assessment`.
