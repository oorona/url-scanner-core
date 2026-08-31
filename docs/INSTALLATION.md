# Installation

## Requirements

- Python 3.10+
- A Google Gemini API key
- Optional: Redis (step-result cache), Chromium for Playwright (page
  content step)

## Install

```sh
pip install git+https://github.com/oorona/url-scanner-core.git
# or, from a checkout:
pip install -e .
# only if you enable the page-content step:
playwright install chromium
```

## Configure

| Variable | Used by | Meaning |
|---|---|---|
| `GEMINI_API_KEY` | `GeminiURLScanner` | API key (or pass `api_key=`) |
| `GEMINI_MODEL` | `GeminiURLScanner` | Model id, e.g. `gemini-2.5-flash` (or pass `model=`) |
| `ANALYSIS_MODE` | `AsyncURLAnalyzer` | `domain` (default) or `full_url` |

`AsyncURLAnalyzer` itself takes `gemini_api_key` and `gemini_model` as
constructor arguments and reads no key from the environment.

Pipeline behaviour lives in `src/urlscanner/analysis_pipeline_config.yaml`
(steps, modes, shared-hosting list, Playwright toggles, temperature). Pass
`pipeline_config_path=` to use your own copy.

## Use

```python
import asyncio
from urlscanner import GeminiURLScanner

async def main():
    async with GeminiURLScanner(analysis_mode="full_url") as scanner:
        result = await scanner.scan("https://example.com/login")
        print(result["assessment_summary"])
        report = await scanner.get_report(result)   # JSON string, only if scam
asyncio.run(main())
```

With Redis caching:

```python
import redis.asyncio as aioredis
r = aioredis.from_url("redis://localhost:6379/0")
scanner = GeminiURLScanner(redis_client=r)
```

## Lint

```sh
uvx ruff check --select=E9,F src
```

There is no test suite yet.
