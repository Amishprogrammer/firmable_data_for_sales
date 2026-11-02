"""Audit pending learned rules. Read-only by default; --apply promotes passing rules only."""
from __future__ import annotations

import argparse
import os
from datetime import datetime, timezone

from pymongo import MongoClient

try:
    from ..learned_rules import evaluate_rule, validate_rule, validation_dataset_version
except ImportError:
    try:
        from firmable.learned_rules import evaluate_rule, validate_rule, validation_dataset_version
    except ImportError:
        from learned_rules import evaluate_rule, validate_rule, validation_dataset_version


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mongo-uri", default="mongodb://localhost:27017")
    parser.add_argument("--database", required=True)
    parser.add_argument("--apply", action="store_true",
                        help="Promote valid pending rules that pass independent-label thresholds")
    parser.add_argument("--limit", type=int, default=0)
    args = parser.parse_args()

    client = MongoClient(args.mongo_uri)
    try:
        db = client[args.database]
        cfg = {
            "min_positive": int(os.getenv("LEARNED_RULE_MIN_POSITIVE", "5")),
            "min_negative": int(os.getenv("LEARNED_RULE_MIN_NEGATIVE", "10")),
            "min_precision": float(os.getenv("LEARNED_RULE_MIN_PRECISION", "0.95")),
            "min_recall": float(os.getenv("LEARNED_RULE_MIN_RECALL", "0.80")),
        }
        examples = list(db.rule_validation_examples.find(
            {"label": {"$in": ["positive", "negative"]}},
            {"_id": 0, "example_id": 1, "rule_type": 1, "label": 1,
             "label_source": 1, "observation": 1},
        ).limit(5000))
        dataset_version = validation_dataset_version(examples)
        cursor = db.learned_rules.find({"status": "pending_validation"})
        if args.limit:
            cursor = cursor.limit(args.limit)

        report = {
            "mode": "apply" if args.apply else "dry_run",
            "rules_checked": 0, "would_activate": 0, "activated": 0,
            "still_pending": 0, "invalid_skipped": 0,
            "dataset_version": dataset_version, "thresholds": cfg, "rules": [],
        }
        for rule in cursor:
            report["rules_checked"] += 1
            rule_id = rule.get("rule_id", str(rule.get("_id")))
            try:
                validate_rule(rule)
                relevant = [e for e in examples if e.get("rule_type") == rule["rule_type"]]
                metrics = evaluate_rule(rule, relevant, **cfg)
                passed = bool(metrics["passed"])
                report["would_activate"] += int(passed)
                if passed and args.apply:
                    now = datetime.now(timezone.utc).isoformat()
                    result = db.learned_rules.update_one(
                        {"_id": rule["_id"], "status": "pending_validation"},
                        {"$set": {
                            "status": "active",
                            "validation": {**metrics, "validated_at": now,
                                           "dataset_version": dataset_version,
                                           "eligible_for_activation": True},
                            "updated_at": now,
                        }},
                    )
                    report["activated"] += int(bool(result.modified_count))
                    report["still_pending"] += int(not bool(result.modified_count))
                else:
                    report["still_pending"] += 1
                report["rules"].append({"rule_id": rule_id,
                                        "result": "pass" if passed else metrics["reason"],
                                        **metrics})
            except Exception as exc:
                # Invalid pending records are reported, never disabled or rewritten.
                report["invalid_skipped"] += 1
                report["rules"].append({
                    "rule_id": rule_id, "result": "invalid_skipped",
                    "error": f"{type(exc).__name__}: {exc}",
                })
        print(report)
    finally:
        client.close()


if __name__ == "__main__":
    main()
