from __future__ import annotations

import argparse, json
from pathlib import Path
from collections import Counter
from datetime import datetime
from .reader import read_records, write_json
from .normalizer import normalise_record
from .resolver import resolve_entities
from .context_builder import build_account_contexts
from .stream_service import StreamService

def prepare(input_path: str, source: str = "shodan"):
    raw_records = list(read_records(input_path))
    observations = [normalise_record(r, source=source) for r in raw_records]
    observations = list({o["observation_id"]: o for o in observations}.values())
    resolution = resolve_entities(observations)
    return raw_records, observations, resolution

def stream_process_records(input_path: str, source: str = "shodan"):
    """Streams records into the pipeline instead of processing as a batch."""
    raw_records = list(read_records(input_path))
    stream_service = StreamService()
    
    for record in raw_records:
        # Produce a "new_data" message for each raw record
        # In a real system, we might batch these.
        msg_id = stream_service.produce("new_data", {
            "raw_record": record,
            "source": source
        })
        # print(f"Produced message {msg_id}")
        
    return len(raw_records)

def run(input_path: str, output_dir: str, source: str = "shodan") -> dict:
    """Legacy JSON-output mode, retained for offline inspection and tests."""
    out = Path(output_dir); out.mkdir(parents=True, exist_ok=True)
    raw_records, observations, resolution = prepare(input_path, source)
    contexts, insights = build_account_contexts(resolution)
    write_json(out / "normalised_observations.json", observations)
    write_json(out / "resolved_entities.json", {k: v for k, v in resolution.items() if not k.startswith("_")})
    write_json(out / "account_contexts.json", contexts)
    write_json(out / "account_insights.json", insights)
    report = {"input_file": str(input_path), "records_read": len(raw_records), "unique_observations": len(observations),
              "assets": len(resolution["assets"]), "domains": len(resolution["domains"]),
              "resolved_accounts": len(resolution["accounts"]), "unresolved_observations": len(resolution["unresolved"]),
              "insights": len(insights), "insights_by_type": dict(Counter(i["type"] for i in insights)),
              "output_files": ["normalised_observations.json", "resolved_entities.json", "account_contexts.json", "account_insights.json"]}
    write_json(out / "run_summary.json", report)
    return report

def main():
    parser = argparse.ArgumentParser(description="Firmable Engine 1 & 2: incremental Shodan ingestion with MongoDB persistence")
    parser.add_argument("input", help="Path to Shodan JSON array or JSONL")
    parser.add_argument("--storage", choices=["mongodb", "json"], default="mongodb")
    parser.add_argument("--mongo-uri", default=None, help="MongoDB URI; defaults to MONGODB_URI or mongodb://127.0.0.1:27017")
    parser.add_argument("--db", default=None, help="Database name; defaults to MONGODB_DATABASE or firmable_intelligence")
    parser.add_argument("--output", default="output", help="Output directory for --storage json")
    parser.add_argument("--source", default="shodan")
    args = parser.parse_args()
    if args.storage == "json":
        result = run(args.input, args.output, args.source)
    else:
        import os
        uri = args.mongo_uri or os.getenv("MONGODB_URI", "mongodb://127.0.0.1:27017")
        db = args.db or os.getenv("MONGODB_DATABASE", "firmable_intelligence")
        
        # Use the new streaming process
        count = stream_process_records(args.input, args.source)
        print(f"Streamed {count} records to the message broker.")
        
        resolution = {} # These would be updated by the consumers in the background
        result = {"status": "streaming", "records_produced": count}
        print(json.dumps(result, indent=2, default=str))
    print(json.dumps(result, indent=2, default=str))
    
if __name__ == "__main__":
    main()
