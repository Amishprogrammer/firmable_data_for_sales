# Background Gemma discovery worker

Ingestion now runs deterministic analyzers, applies active learned rules, checks the discovery cache, and enqueues only eligible cache misses. It does not call Ollama/Gemma inline.

Run the web application and worker as separate processes from the `firmable_data_for_sales` directory (with the same MongoDB and Ollama environment variables):

```bash
python3.11 -m uvicorn firmable_intelligence.firmable.webapp:app --host 127.0.0.1 --port 8000 --reload
```

In a second terminal:

```bash
python3.11 -m firmable_intelligence.firmable.discovery_worker
```

Before the first run after upgrading, migrate Gemma discovery findings written by the earlier schema so they can be reused by evidence fingerprint:

```bash
python3.11 -m firmable_intelligence.firmable.discovery_worker --backfill-cache
```

This migration does not call Gemma. It links older candidate records to the normalized evidence fingerprint of their original observation.

Drain currently available jobs and exit:

```bash
python3.11 -m firmable_intelligence.firmable.discovery_worker --once
```

Limit a worker run:

```bash
python3.11 -m firmable_intelligence.firmable.discovery_worker --max-jobs 25
```

## Queue and cache behavior

- `llm_discovery_queue` stores one job per evidence fingerprint and domain. Jobs are claimed atomically and have a 10-minute lease.
- Failures retry with exponential backoff and become terminal after four attempts. A later matching observation can re-queue a terminally failed job.
- `llm_discovery_findings` stores candidate discoveries and completion markers, including negative model results. Fingerprints are domain-specific and versioned.
- Previously discovered candidates are linked to new observations through `reused_by_observation_ids` and shown separately in prospect details.
- Cached candidates do not become production findings. Only deterministic detections and active validated learned rules affect production findings and security scoring.
- Upload `status`/`ingestion_status` reflects completion of ingestion. `discovery_status` tracks pending, completed, or partial background discovery.

## Score semantics

- `signal_score` / `infrastructure_score` measures infrastructure footprint (assets, domains, technology fingerprints).
- `security_risk_score` is calculated separately from stored finding severity counts.
- P1–P4 priority now derives from the security risk score. Accounts with no stored security findings receive P4 / zero observed risk, with an explicit caveat that this does not prove the account is secure.
- Prospect API responses include component-level score breakdowns. The detail view renders the calculation.

The worker and web process must use the same `MONGODB_URI`, `MONGODB_DATABASE`, `OLLAMA_URL`, `OLLAMA_MODEL`, and `OLLAMA_TIMEOUT` settings.
