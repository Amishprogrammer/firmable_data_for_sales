"""Export rule-specific observations for manual validation review (read-only).

For every pending rule, exports every matching observation plus a deterministic
sample of non-matching observations. Neither group is pre-labelled: reviewers
must decide whether the rule's proposed result is actually true for each row.
"""
from __future__ import annotations
import argparse
import csv
import json
import random
from datetime import datetime, timezone
from pathlib import Path
from pymongo import MongoClient

try:
    from ..learned_rules import rule_matches, validate_rule
except ImportError:
    try:
        from firmable.learned_rules import rule_matches, validate_rule
    except ImportError:
        from learned_rules import rule_matches, validate_rule


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mongo-uri", default="mongodb://localhost:27017")
    parser.add_argument("--database", required=True)
    parser.add_argument("--output", default="rule_validation_review.csv")
    parser.add_argument("--nonmatch-sample", type=int, default=30,
                        help="Non-matching observations sampled per rule (default: 30)")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--limit-observations", type=int, default=0,
                        help="Optional cap for a quick test; 0 scans all observations")
    args = parser.parse_args()
    if args.nonmatch_sample < 0:
        parser.error("--nonmatch-sample must be >= 0")
    rng = random.Random(args.seed)
    client = MongoClient(args.mongo_uri)
    output = Path(args.output)
    counts = {"rules": 0, "matching_candidates": 0, "nonmatching_sample": 0, "invalid_rules": 0}
    try:
        db = client[args.database]
        rules = list(db.learned_rules.find({"status": "pending_validation"}, {"_id": 0}))
        with output.open("w", encoding="utf-8-sig", newline="") as handle:
            fields = ["example_id", "rule_id", "rule_type", "candidate_match",
                      "proposed_result", "observation_id", "source", "label",
                      "label_source", "observation_json"]
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            for rule in rules:
                counts["rules"] += 1
                try:
                    validate_rule(rule)
                except Exception:
                    counts["invalid_rules"] += 1
                    continue
                matches = []
                nonmatches = []
                nonmatches_seen = 0
                cursor = db.observations.find({}, {"_id": 0})
                if args.limit_observations:
                    cursor = cursor.limit(args.limit_observations)
                for observation in cursor:
                    if rule_matches(observation, rule):
                        matches.append(observation)
                    elif args.nonmatch_sample:
                        # Reservoir sample so memory remains bounded for non-matches.
                        if len(nonmatches) < args.nonmatch_sample:
                            nonmatches.append(observation)
                        else:
                            j = rng.randrange(nonmatches_seen + 1)
                            if j < args.nonmatch_sample:
                                nonmatches[j] = observation
                        nonmatches_seen += 1
                for is_match, observations in ((True, matches), (False, nonmatches)):
                    for observation in observations:
                        observation_id = observation.get("observation_id")
                        source = observation.get("source")
                        identity = f"{rule.get('rule_id')}:{source}:{observation_id}"
                        writer.writerow({
                            "example_id": identity,
                            "rule_id": rule.get("rule_id"),
                            "rule_type": rule.get("rule_type"),
                            "candidate_match": str(is_match).lower(),
                            "proposed_result": json.dumps(rule.get("result", {}), ensure_ascii=False, sort_keys=True),
                            "observation_id": observation_id,
                            "source": source,
                            "label": "", "label_source": "",
                            "observation_json": json.dumps(observation, ensure_ascii=False, default=str, separators=(",", ":")),
                        })
                        counts["matching_candidates" if is_match else "nonmatching_sample"] += 1
        print({**counts, "output": str(output.resolve()), "generated_at": datetime.now(timezone.utc).isoformat(),
               "note": "candidate_match is a matching hint, not a label; adjudicate every example independently"})
    finally:
        client.close()


if __name__ == "__main__":
    main()
