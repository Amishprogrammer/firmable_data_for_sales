from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from pymongo import ASCENDING, MongoClient

from .analyzers import analyze_account
from .context_builder import build_single_account_context
from .technology import extract_technologies
from .utils.bson_serializer import make_bson_safe
from .learned_rules import LearnedRuleService


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def _relationship_id(item: dict) -> str:
    key = "|".join(
        str(item.get(k, ""))
        for k in ("from_type", "from_id", "relationship", "to_type", "to_id")
    )
    return hashlib.sha256(key.encode()).hexdigest()[:24]


def _context_hash(context: dict) -> str:
    stable = {
        key: value
        for key, value in context.items()
        if key not in {"generated_at", "context_version", "context_hash"}
    }
    return hashlib.sha256(
        json.dumps(stable, sort_keys=True, ensure_ascii=False, default=str).encode()
    ).hexdigest()


def _fingerprint_id(asset_id: str, normalized_name: str) -> str:
    key = f"{asset_id}|{normalized_name}"
    return hashlib.sha256(key.encode()).hexdigest()[:24]


class MongoStore:
    """MongoDB repository for idempotent ingestion, fingerprints and contexts."""

    def __init__(self, uri: str, database: str):
        self.client = MongoClient(
            uri, serverSelectionTimeoutMS=3000, appname="firmable-intelligence"
        )
        self.db = self.client[database]
        self.client.admin.command("ping")
        self._ensure_indexes()

    def close(self):
        self.client.close()

    def _ensure_indexes(self):
        self.db.raw_observations.create_index(
            [("source", ASCENDING), ("observation_id", ASCENDING)], unique=True
        )
        self.db.observations.create_index(
            [("source", ASCENDING), ("observation_id", ASCENDING)], unique=True
        )
        self.db.observations.create_index("account_ids")
        self.db.observations.create_index("asset_id")
        self.db.assets.create_index("asset_id", unique=True)
        self.db.domains.create_index("domain_id", unique=True)
        self.db.domains.create_index("domain", unique=True)
        self.db.accounts.create_index("account_id", unique=True)
        self.db.accounts.create_index("primary_domain", unique=True)
        self.db.relationships.create_index("relationship_id", unique=True)
        self.db.insights.create_index("insight_id", unique=True)
        self.db.insights.create_index([("account_id", ASCENDING), ("type", ASCENDING)])
        self.db.account_contexts.create_index("account_id", unique=True)
        self.db.account_context_versions.create_index(
            [("account_id", ASCENDING), ("context_version", ASCENDING)], unique=True
        )
        self.db.ingestion_batches.create_index("batch_id", unique=True)

        self.db.technology_fingerprints.create_index("fingerprint_id", unique=True)
        self.db.technology_fingerprints.create_index(
            [("asset_id", ASCENDING), ("normalized_name", ASCENDING)], unique=True
        )
        self.db.technology_fingerprints.create_index("account_ids")
        self.db.technology_fingerprints.create_index("evidence.observation_id")
        self.db.technology_fingerprint_observations.create_index(
            [("source", ASCENDING), ("observation_id", ASCENDING)], unique=True
        )
        self.db.learned_rules.create_index("rule_id", unique=True)
        self.db.learned_rules.create_index([("rule_type", ASCENDING), ("status", ASCENDING), ("priority", ASCENDING)])
        self.db.rule_validation_examples.create_index([("rule_type", ASCENDING), ("label", ASCENDING)])
        self.db.rule_validation_examples.create_index("example_id", unique=True)
        self.db.llm_observation_cache.create_index("cache_key", unique=True)
        self.db.llm_discovery_findings.create_index(
            [("fingerprint", ASCENDING), ("domain", ASCENDING), ("status", ASCENDING)]
        )
        self.db.llm_discovery_findings.create_index("discovery_id", unique=True)
        self.db.llm_discovery_queue.create_index("job_id", unique=True)
        self.db.llm_discovery_queue.create_index(
            [("status", ASCENDING), ("next_attempt_at", ASCENDING), ("created_at", ASCENDING)]
        )
        self.db.llm_discovery_queue.create_index(
            [("status", ASCENDING), ("locked_until", ASCENDING)]
        )

    def ingest(
        self,
        input_path: str,
        source: str,
        observations: list[dict],
        resolution: dict,
        session_id: str | None = None,
        chunk_index: int | None = None,
    ) -> dict:
        batch_id = hashlib.sha256(
            f"{source}|{input_path}|{_utcnow()}".encode()
        ).hexdigest()[:20]
        self.db.ingestion_batches.insert_one(
            {
                "batch_id": batch_id,
                "source": source,
                "input_path": input_path,
                "started_at": _utcnow(),
                "records_received": len(observations),
                "status": "processing",
                "session_id": session_id,
                "chunk_index": chunk_index
            }
        )

        account_observations = resolution.get("_account_observations", {})
        obs_to_accounts: dict[str, list[str]] = {}
        for account_id, items in account_observations.items():
            for obs in items:
                obs_to_accounts.setdefault(obs["observation_id"], []).append(account_id)

        asset_for_obs = {}
        for asset in resolution.get("assets", []):
            for obs_id in asset.get("observation_ids", []):
                asset_for_obs[obs_id] = asset["asset_id"]

        inserted_observations = []
        for obs in observations:
            obs_id = obs["observation_id"]
            account_ids = sorted(set(obs_to_accounts.get(obs_id, [])))
            asset_id = asset_for_obs.get(obs_id)
            raw = make_bson_safe(obs.get("raw", {}))
            if session_id:
                self.db.session_observations.update_one(
                    {
                        "session_id": session_id,
                        "observation_id": obs_id,
                    },
                    {
                        "$set": {
                            "session_id": session_id,
                            "observation_id": obs_id,
                            "source": source,
                            "account_ids": account_ids,
                            "asset_id": asset_id,
                            "batch_id": batch_id,
                            "chunk_index": chunk_index,
                        }
                    },
                    upsert=True,
                )

            self.db.raw_observations.update_one(
                {"source": source, "observation_id": obs_id},
                {
                    "$setOnInsert": {
                        "source": source,
                        "observation_id": obs_id,
                        "raw": raw,
                        "first_ingested_at": _utcnow(),
                        "batch_id": batch_id,
                    }
                },
                upsert=True,
            )

            stored = dict(obs)
            stored.pop("raw", None)
            stored = make_bson_safe(stored)
            if not isinstance(stored, dict):
                raise TypeError(
                    f"Expected dictionary after BSON serialization, got {type(stored)}"
                )
            stored.update(
                {
                    "source": source,
                    "asset_id": asset_id,
                    "account_ids": account_ids,
                    "first_ingested_at": _utcnow(),
                    "last_ingested_at": _utcnow(),
                    "last_batch_id": batch_id,
                    "session_id": session_id,
                }
            )
            result = self.db.observations.update_one(
                {"source": source, "observation_id": obs_id},
                {"$setOnInsert": stored},
                upsert=True,
            )
            if result.upserted_id is not None:
                inserted_observations.append({**stored, "raw": raw})

        self._upsert_entities(resolution)

        affected_accounts = set()
        new_ids = {obs["observation_id"] for obs in inserted_observations}
        for account_id, items in account_observations.items():
            if any(obs["observation_id"] in new_ids for obs in items):
                affected_accounts.add(account_id)

        # Deterministic rules always run first. Gemma is called only for a domain
        # (technology or risk) that produced no deterministic result and has no
        # active learned rule match.
        new_account_findings = []
        account_for_observation = {}
        for account_id, items in account_observations.items():
            fresh = [obs for obs in items if obs["observation_id"] in new_ids]
            for obs in fresh:
                account_for_observation.setdefault(obs["observation_id"], account_id)
            if fresh:
                new_account_findings.extend(analyze_account(account_id, fresh))

        assigned_new = {
            obs["observation_id"]
            for items in account_observations.values()
            for obs in items
            if obs["observation_id"] in new_ids
        }
        for obs in inserted_observations:
            if obs["observation_id"] not in assigned_new:
                new_account_findings.extend(analyze_account(None, [obs]))

        learned_service = LearnedRuleService(self.db)
        discovery_eligible_observations = 0
        discovery_skipped_observations = 0
        discovery_cache_hits = 0
        discovery_jobs_queued = 0
        learned_rules_proposed = 0
        learned_rules_activated = 0
        learned_rule_errors = []
        for obs in inserted_observations:
            deterministic_technologies = extract_technologies(obs)
            deterministic_risks = analyze_account(
                account_for_observation.get(obs["observation_id"]), [obs]
            )
            try:
                learned = learned_service.process_unhandled(
                    obs,
                    technology_handled=bool(deterministic_technologies),
                    risk_handled=bool(deterministic_risks),
                )
                discovery_eligible_observations += int(learned["discovery_eligible_domains"] > 0)
                discovery_skipped_observations += int(learned["discovery_skipped"])
                discovery_cache_hits += learned["discovery_cache_hits"]
                discovery_jobs_queued += learned["discovery_jobs_queued"]
                learned_rules_proposed += learned["rules_proposed"]
                learned_rules_activated += learned["rules_activated"]
                obs["_learned_technologies"] = learned["technologies"]
                for finding in learned["insights"]:
                    finding["account_id"] = account_for_observation.get(obs["observation_id"])
                    new_account_findings.append(finding)
            except Exception as exc:
                learned_rule_errors.append({
                    "observation_id": obs.get("observation_id"),
                    "error": str(exc)[:500],
                })
        self._upsert_insights(new_account_findings)

        # Backfill existing persisted observations once after deploying this feature.
        # Thereafter, only newly inserted observations are processed.
        if self.db.technology_fingerprint_observations.count_documents({}) == 0:
            fingerprint_source = list(
                self.db.observations.find({}, {"_id": 0, "raw": 0})
            )
            learned_by_id = {
                item["observation_id"]: item.get("_learned_technologies", [])
                for item in inserted_observations
            }
            for item in fingerprint_source:
                if item.get("observation_id") in learned_by_id:
                    item["_learned_technologies"] = learned_by_id[item["observation_id"]]
        else:
            fingerprint_source = inserted_observations
        fingerprints_added = self._upsert_technology_fingerprints(
            fingerprint_source, source
        )

        # Rebuild contexts from persisted history and current fingerprint aggregates.
        accounts_to_rebuild = set(affected_accounts)
        for account_doc in self.db.accounts.find({}, {"_id": 0, "account_id": 1}):
            account_id = account_doc.get("account_id")
            if account_id:
                accounts_to_rebuild.add(account_id)

        updated_contexts = 0
        for account_id in sorted(accounts_to_rebuild):
            account = self.db.accounts.find_one({"account_id": account_id})
            if not account:
                continue

            account_obs = list(
                self.db.observations.find(
                    {"account_ids": account_id}, {"_id": 0, "raw": 0}
                )
            )
            findings = list(
                self.db.insights.find({"account_id": account_id}, {"_id": 0})
            )
            context = build_single_account_context(account, account_obs, findings)
            context["technology_summary"] = self._technology_summary(account_id)

            if self._save_context_if_changed(context):
                updated_contexts += 1

        summary = {
            "batch_id": batch_id,
            "source": source,
            "records_received": len(observations),
            "new_observations": len(inserted_observations),
            "duplicate_observations": len(observations) - len(inserted_observations),
            "assets_seen": len(resolution.get("assets", [])),
            "accounts_touched": len(affected_accounts),
            "technology_fingerprints_upserted": fingerprints_added,
            "contexts_updated": updated_contexts,
            "new_insights": len(new_account_findings),
            "llm_calls": 0,
            "discovery_eligible_observations": discovery_eligible_observations,
            "discovery_skipped_observations": discovery_skipped_observations,
            "discovery_cache_hits": discovery_cache_hits,
            "discovery_jobs_queued": discovery_jobs_queued,
            "learned_rules_proposed": learned_rules_proposed,
            "learned_rules_activated": learned_rules_activated,
            "learned_rule_errors": learned_rule_errors,
            "completed_at": _utcnow(),
            "status": "completed",
        }
        return summary

    def _upsert_technology_fingerprints(
        self, observations: list[dict], default_source: str
    ) -> int:
        upserted_count = 0
        for observation in observations:
            source = observation.get("source") or default_source
            observation_id = observation["observation_id"]

            marker = self.db.technology_fingerprint_observations.find_one(
                {"source": source, "observation_id": observation_id}
            )
            if marker:
                continue

            asset_id = observation.get("asset_id")
            if not asset_id:
                # Keep the marker absent so the record can be retried if it is resolved later.
                continue

            asset = observation.get("asset") or {}
            observed_at = observation.get("observed_at") or observation.get(
                "first_ingested_at"
            ) or _utcnow()
            account_ids = observation.get("account_ids") or []
            evidence_base = {
                "observation_id": observation_id,
                "source": source,
                "ip": asset.get("ip"),
                "port": asset.get("port"),
                "transport": asset.get("transport"),
                "hostnames": asset.get("hostnames") or [],
                "domains": asset.get("all_domains") or asset.get("domains") or [],
                "observed_at": observed_at,
            }

            extracted = extract_technologies(observation)
            extracted.extend(observation.get("_learned_technologies") or [])
            # De-duplicate deterministic and learned outputs by canonical identity.
            unique = {}
            for item in extracted:
                if item.get("normalized_name"):
                    unique[item["normalized_name"]] = item
            for technology in unique.values():
                name = technology["normalized_name"]
                fingerprint_id = _fingerprint_id(asset_id, name)
                evidence = {
                    **evidence_base,
                    "detection_methods": technology["detection_methods"],
                    "detected_values": technology.get("detected_values", []),
                    "versions": technology.get("versions", []),
                }

                if technology.get("version"):
                    evidence["version"] = technology["version"]
                evidence = make_bson_safe(evidence)
                now = _utcnow()
                self.db.technology_fingerprints.update_one(
                    {"fingerprint_id": fingerprint_id},
                    {
                        "$setOnInsert": {
                            "fingerprint_id": fingerprint_id,
                            "asset_id": asset_id,
                            "normalized_name": name,
                            "created_at": now,
                        },
                        "$set": {"updated_at": now,
                                "technology": technology["technology"],
                                "category": technology["category"]},
                        "$max": {"confidence": technology["confidence"], "last_seen": observed_at},
                        "$min": {"first_seen": observed_at},
                        "$addToSet": {
                            "account_ids": {"$each": account_ids},
                            "detection_methods": {"$each": technology["detection_methods"]},
                            "evidence": evidence,
                            "versions": {
                                "$each": technology.get("versions", [])
                            }
                        },
                    },
                    upsert=True,
                )
                fingerprint = self.db.technology_fingerprints.find_one(
                    {"fingerprint_id": fingerprint_id},
                    {"_id": 0, "evidence.observation_id": 1},
                )
                evidence_ids = {
                    item["observation_id"]
                    for item in (fingerprint or {}).get("evidence", [])
                }
                self.db.technology_fingerprints.update_one(
                    {"fingerprint_id": fingerprint_id},
                    {
                        "$set": {
                            "supporting_observations": len(evidence_ids),
                            "evidence_backed": True,
                        }
                    },
                )
                upserted_count += 1

            # Mark only after all technology writes for this observation succeed.
            self.db.technology_fingerprint_observations.insert_one(
                {
                    "source": source,
                    "observation_id": observation_id,
                    "processed_at": _utcnow(),
                    "technology_count": len(unique),
                }
            )
        return upserted_count

    def _technology_summary(self, account_id: str) -> dict[str, Any]:
        fingerprints = list(
            self.db.technology_fingerprints.find(
                {"account_ids": account_id},
                {
                    "_id": 0,
                    "technology": 1,
                    "normalized_name": 1,
                    "category": 1,
                    "asset_id": 1,
                    "supporting_observations": 1,
                    "confidence": 1,
                },
            )
        )
        categories: dict[str, int] = {}
        for fingerprint in fingerprints:
            category = fingerprint.get("category") or "unknown"
            categories[category] = categories.get(category, 0) + 1

        return {
            "total_technologies": len(fingerprints),
            "categories": categories,
            "technologies": sorted(
                {item.get("technology") for item in fingerprints if item.get("technology")}
            ),
            "assets_with_technology_evidence": len(
                {item.get("asset_id") for item in fingerprints if item.get("asset_id")}
            ),
            "technology_observation_links": sum(
                item.get("supporting_observations", 0) for item in fingerprints
            ),
            "evidence_backed": bool(fingerprints)
            and all(item.get("supporting_observations", 0) > 0 for item in fingerprints),
        }

    def _upsert_entities(self, resolution: dict):
        for asset in resolution.get("assets", []):
            asset_fields = {
                key: value
                for key, value in asset.items()
                if key
                not in {
                    "observation_ids", "ports", "domains", "products",
                    "providers", "asns", "first_seen", "last_seen",
                }
            }
            update_doc = {
                "$set": asset_fields,
                "$addToSet": {
                    "observation_ids": {"$each": asset.get("observation_ids", [])},
                    "ports": {"$each": asset.get("ports", [])},
                    "domains": {"$each": asset.get("domains", [])},
                    "products": {"$each": asset.get("products", [])},
                    "providers": {"$each": asset.get("providers", [])},
                    "asns": {"$each": asset.get("asns", [])},
                },
            }
            if asset.get("first_seen"):
                update_doc["$min"] = {"first_seen": asset["first_seen"]}
            if asset.get("last_seen"):
                update_doc["$max"] = {"last_seen": asset["last_seen"]}
            self.db.assets.update_one(
                {"asset_id": asset["asset_id"]}, update_doc, upsert=True
            )

        for domain in resolution.get("domains", []):
            doc = dict(domain)
            doc.pop("observation_ids", None)
            doc.pop("asset_ids", None)
            self.db.domains.update_one(
                {"domain_id": domain["domain_id"]},
                {
                    "$setOnInsert": doc,
                    "$addToSet": {
                        "observation_ids": {"$each": domain.get("observation_ids", [])},
                        "asset_ids": {"$each": domain.get("asset_ids", [])},
                    },
                },
                upsert=True,
            )

        for account in resolution.get("accounts", []):
            doc = {
                key: value
                for key, value in account.items()
                if key not in {"asset_ids", "domains", "observation_ids"}
            }
            self.db.accounts.update_one(
                {"account_id": account["account_id"]},
                {
                    "$setOnInsert": doc,
                    "$addToSet": {
                        "asset_ids": {"$each": account.get("asset_ids", [])},
                        "domains": {"$each": account.get("domains", [])},
                        "observation_ids": {"$each": account.get("observation_ids", [])},
                    },
                    "$set": {"last_seen_in_ingestion": _utcnow()},
                },
                upsert=True,
            )

        for relationship in resolution.get("relationships", []):
            relationship_id = _relationship_id(relationship)
            self.db.relationships.update_one(
                {"relationship_id": relationship_id},
                {
                    "$setOnInsert": {
                        **relationship,
                        "relationship_id": relationship_id,
                        "first_seen": _utcnow(),
                    },
                    "$set": {"last_seen": _utcnow()},
                },
                upsert=True,
            )

    def _upsert_insights(self, findings: list[dict]):
        for finding in findings:
            now = _utcnow()
            self.db.insights.update_one(
                {"insight_id": finding["insight_id"]},
                {
                    "$setOnInsert": {**finding, "first_detected": now},
                    "$set": {
                        "last_observed": finding.get("observed_at"),
                        "updated_at": now,
                    },
                },
                upsert=True,
            )

    def _save_context_if_changed(self, context: dict):
        context = make_bson_safe(context)
        if not isinstance(context, dict):
            raise TypeError(
                f"Expected dictionary after BSON serialization, got {type(context)}"
            )

        account_id = context["account_id"]
        digest = _context_hash(context)
        current = self.db.account_contexts.find_one({"account_id": account_id})
        if current and current.get("context_hash") == digest:
            return False

        version = (current or {}).get("context_version", 0) + 1
        context.update(
            {
                "context_version": version,
                "generated_at": _utcnow(),
                "context_hash": digest,
            }
        )
        self.db.account_context_versions.insert_one(dict(context))
        self.db.account_contexts.replace_one(
            {"account_id": account_id}, context, upsert=True
        )
        return True


def run_mongodb(
    uri: str,
    database: str,
    input_path: str,
    source: str,
    observations: list[dict],
    resolution: dict,
) -> dict:
    store = MongoStore(uri, database)
    try:
        return store.ingest(input_path, source, observations, resolution)
    finally:
        store.close()
