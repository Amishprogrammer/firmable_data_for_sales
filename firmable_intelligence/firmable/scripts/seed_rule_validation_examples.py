"""Import explicitly labelled historical observations for learned-rule validation.

Input JSONL: one object per line:
{"example_id":"...","rule_type":"technology","label":"positive","observation":{...normalized observation...}}
Only use adjudicated labels. Do NOT label an observation negative merely because the
current extractor did not detect a technology or risk.
"""
import argparse
import hashlib
import json
from pymongo import MongoClient


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("input", help="Labelled JSONL file")
    parser.add_argument("--mongo-uri", default="mongodb://localhost:27017")
    parser.add_argument("--database", required=True)
    args = parser.parse_args()

    client = MongoClient(args.mongo_uri)
    collection = client[args.database].rule_validation_examples
    collection.create_index("example_id", unique=True)
    inserted = updated = skipped = 0
    with open(args.input, encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            if not line.strip():
                continue
            row = json.loads(line)
            if row.get("rule_type") not in {"technology", "risk"}:
                raise ValueError(f"line {line_no}: rule_type must be technology or risk")
            if row.get("label") not in {"positive", "negative"}:
                raise ValueError(f"line {line_no}: label must be positive or negative")
            if not isinstance(row.get("observation"), dict) or not row["observation"]:
                raise ValueError(f"line {line_no}: observation must be a non-empty normalized object")
            observation = row["observation"]
            identity = row.get("example_id") or hashlib.sha256(
                f"{row['rule_type']}|{row['label']}|{observation.get('source')}|{observation.get('observation_id')}".encode()
            ).hexdigest()
            label_source = str(row.get("label_source") or "").strip()
            if not label_source or label_source.casefold() in {
                "gemma", "llm", "model", "auto", "automatic", "generated"
            }:
                raise ValueError(f"line {line_no}: label_source must identify an independent adjudication source")
            doc = {
                "example_id": identity,
                "rule_type": row["rule_type"],
                "label": row["label"],
                "observation": observation,
                "label_source": label_source,
                "labelled_at": row.get("labelled_at"),
            }
            result = collection.update_one({"example_id": identity}, {"$set": doc}, upsert=True)
            if result.upserted_id:
                inserted += 1
            elif result.modified_count:
                updated += 1
            else:
                skipped += 1
    client.close()
    print({"inserted": inserted, "updated": updated, "unchanged": skipped})


if __name__ == "__main__":
    main()
