# Firmable Intelligence — Incremental Engine 1 & 2

Python ingestion, entity consolidation, account context and evidence-linked insights, persisted in local MongoDB.

## Requirements

- Python 3.10+
- MongoDB running locally (default `mongodb://127.0.0.1:27017`)

Install dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

On macOS/Homebrew, start your installed MongoDB service before ingestion. For example, if using MongoDB Community 8.0:

```bash
brew services start mongodb-community@8.0
mongosh "mongodb://127.0.0.1:27017" --eval 'db.runCommand({ ping: 1 })'
```

## Run incremental MongoDB ingestion

```bash
python -m firmable.pipeline /path/to/top_50.json
```

Optional configuration:

```bash
export MONGODB_URI="mongodb://127.0.0.1:27017"
export MONGODB_DATABASE="firmable_intelligence"
python -m firmable.pipeline /path/to/new_shodan_export.json
```

Or pass `--mongo-uri` and `--db`. The default database is `firmable_intelligence`.

For the old JSON-file output mode:

```bash
python -m firmable.pipeline /path/to/top_50.json --storage json --output output
```

## MongoDB collections

| Collection | Purpose |
|---|---|
| `ingestion_batches` | Per-file ingestion status and counts |
| `raw_observations` | Original source records, retained for audit/reprocessing |
| `observations` | Normalised, deduplicated observations with account and asset links |
| `assets` | Consolidated IP-level assets |
| `domains` | Domains and observed asset associations |
| `accounts` | Domain-derived account candidates and linked assets |
| `relationships` | Explicit entity links with confidence and evidence basis |
| `insights` | Evidence-linked findings, retained across ingestions |
| `account_contexts` | Latest context for each affected account |
| `account_context_versions` | Immutable history of changed account contexts |

## Incremental behaviour

1. Observation IDs are deterministic for a source and canonical raw record. Unique indexes prevent duplicate observations.
2. New records are linked to deterministic asset, domain and account IDs.
3. Only newly inserted observations generate new insight documents. Existing insights are retained.
4. Only accounts touched by newly inserted observations have their context recomputed. The recomputation uses all observations and insights already stored for that account.
5. Context versions are appended only when the structured context changes. Re-ingesting the same file should result in zero new observations and zero account context rebuilds.

This is incremental at the observation/account level, not a full change-data-capture system. A changed raw record produces a new observation; the earlier observation and its insight remain as historical evidence.

## Verify data

```javascript
use firmable_intelligence
db.ingestion_batches.find().sort({started_at: -1}).limit(5)
db.accounts.find({}, {account_id: 1, primary_domain: 1, asset_ids: 1})
db.account_contexts.find({}, {account_id: 1, context_version: 1, infrastructure: 1})
db.insights.find().limit(10)
```

## Tests

```bash
python -m unittest discover -s tests -v
```

## Important modelling rules

- A Shodan record is an observation, not a business account.
- IPs are consolidated into assets; services remain observation-level facts.
- Domain association is not proof of legal business ownership.
- Hosting organisation, ISP, CDN and domain ownership remain distinct.
- Port-based matches are potential signals, not confirmed service vulnerabilities.
- CVE associations retain the source verification flag.
- Unresolved observations are retained rather than forcibly assigned to accounts.
- Existing observations and insights are not deleted when new data arrives.

## Current limitations

- Entity resolution is conservative and domain-driven; company ownership enrichment and manual review are future work.
- If an existing observation's source payload changes, it is stored as a new observation version by content hash; historical findings are retained.
- Context refresh currently runs per affected account. For very large accounts, add account-level queues and incremental aggregation.
- The current analyzer rules are heuristics, not vulnerability verification.
