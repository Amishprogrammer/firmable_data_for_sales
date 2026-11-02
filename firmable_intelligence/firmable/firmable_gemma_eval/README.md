# Firmable Intelligence — Gemma Prompt Evaluation Harness

A local, non-production harness for evaluating Gemma technology discovery, insight discovery, and candidate verification against Shodan JSON.

**It does not connect to MongoDB and does not modify your existing Firmable pipeline.**

## 1. Requirements

- Python 3.10+
- Ollama installed and running
- Gemma model pulled locally

```bash
ollama pull gemma4:e4b
ollama serve
```

If Ollama is already running as a background service, do not start a second server.

## 2. Setup

```bash
cd firmable_gemma_eval
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

No third-party Python packages are required.

## 3. Run a small smoke test

Copy `top_500.json` into this directory, or provide its absolute path:

```bash
python runner.py /path/to/top_500.json --limit 10 --output results_10
```

Run technology discovery only:

```bash
python runner.py /path/to/top_500.json --limit 10 --skip-insights --skip-verifier
```

Run the full 500 records:

```bash
python runner.py /path/to/top_500.json --limit 0 --output results_500
```

The full run can take time because it makes separate model calls per observation and stage. Start small first.

## 4. Configure Ollama

Defaults:
- URL: `http://localhost:11434`
- Model: `gemma4:e4b`
- Temperature: `0`
- Context: `8192`
- Request timeout: `180` seconds

Override with environment variables:

```bash
export OLLAMA_URL=http://localhost:11434
export OLLAMA_MODEL=gemma4:e4b
export OLLAMA_TIMEOUT=240
export OLLAMA_NUM_CTX=8192
export OLLAMA_TEMPERATURE=0
export OLLAMA_MAX_RETRIES=2
```

Or pass `--model`, `--timeout`, and `--num-ctx` on the command line.

## 5. Output files

- `technology_results.jsonl`: raw parsed technology-discovery response per record
- `insight_results.jsonl`: raw parsed insight-discovery response per record
- `verification_results.jsonl`: verifier decisions for generated insight candidates
- `technology_candidates.jsonl`: flattened technology candidates with local evidence-reference checks
- `insight_candidates.jsonl`: flattened insight candidates with deterministic guardrail results
- `errors.jsonl`: failed model calls or parsing errors
- `report.json`: counts, latency, candidate totals, guardrail failures and verifier decisions

A candidate with `_local_checks` errors must not be accepted automatically. Treat any error as a failed validation.

## 6. Important interpretation notes

This harness is a first benchmark, not a production acceptance pipeline:
- Each Shodan record is processed independently. It does not establish relationships between assets.
- It does not calibrate model confidence.
- It does not independently verify product lifecycle or CVE data against external sources.
- Gemma verifies its own generated candidates, so verifier agreement is not independent evidence.
- The deterministic checks are guardrails, not a full semantic validator.
- Review false positives and false negatives before changing production behavior.

For this dataset, be especially strict about CDN/WAF/provider attribution, reverse DNS, Shodan module/banner conflicts, EOL tags, and temporal claims from a single snapshot.

## 7. Suggested evaluation sequence

1. Run `--limit 10` and confirm valid JSON and correct evidence IDs.
2. Inspect every candidate in `insight_candidates.jsonl`.
3. Compare technology candidates against CPE, product, version, banner and HTTP component evidence.
4. Inspect rejected/deferred verifier decisions.
5. Run `--limit 0` only after the smoke test works.
6. Tune prompts and rerun using a separate output directory so runs can be compared.

**Prompt tuning is not model fine-tuning.** These files change instructions to the model; they do not update Gemma weights.
