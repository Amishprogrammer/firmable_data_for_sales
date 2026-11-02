from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


RULE_SCHEMA_VERSION = 1
ALLOWED_RULE_TYPES = {"technology", "risk"}
ALLOWED_OPERATORS = {"equals", "contains", "prefix", "suffix", "regex", "in"}
# Deliberately narrow: rules may inspect evidence, never identity or arbitrary Mongo paths.
ALLOWED_FIELDS = {
    "http.server", "http.title", "http.components", "http.html", "http.headers",
    "service.product", "service.version", "service.name", "service.cpe",
    "service.banner", "service.data", "ssh.kex.kex_algorithms",
    "ssl.versions", "ssl.cert.expired", "ssl.cert.subject",
    "ftp.banner", "smtp.banner", "dns.answer", "asset.port", "asset.transport",
    "raw.data",
}

TECHNOLOGY_EVIDENCE_FIELDS = (
    "service.product",
    "service.name",
    "service.cpe",
    "service.banner",
    "service.version",
    "http.server",
    "http.title",
    "http.components",
    "ftp.banner",
    "smtp.banner",
)

WEAK_TLS_VERSIONS = {
    "ssl 2.0",
    "ssl 3.0",
    "sslv3",
    "tls 1.0",
    "tls 1.1",
    "tlsv1",
    "tlsv1.0",
    "tlsv1.1",
}


def _has_meaningful_value(value: Any) -> bool:
    if value is None or value is False:
        return False

    if isinstance(value, str):
        return bool(value.strip())

    if isinstance(value, (list, dict)):
        return bool(value)

    return True


def _normalize_tls_version(value: Any) -> str:
    text = str(value).strip().casefold().replace("_", " ")
    text = re.sub(r"\\s+", " ", text)
    aliases = {
        "ssl2": "ssl 2.0", "ssl 2": "ssl 2.0", "sslv2": "ssl 2.0",
        "sslv2.0": "ssl 2.0", "ssl3": "ssl 3.0", "ssl 3": "ssl 3.0",
        "sslv3": "ssl 3.0", "sslv3.0": "ssl 3.0",
        "tlsv1": "tls 1.0", "tlsv1.0": "tls 1.0", "tls 1": "tls 1.0",
        "tlsv1.1": "tls 1.1", "tlsv1.2": "tls 1.2", "tlsv1.3": "tls 1.3",
    }
    return aliases.get(text, text)


def canonical_condition_signature(rule: dict) -> str:
    conditions = []
    for condition in rule.get("conditions", []):
        value = condition.get("value")
        if isinstance(value, str):
            value = value.strip().casefold()
        elif isinstance(value, list):
            value = sorted(str(item).strip().casefold() for item in value)
        conditions.append({
            "field": condition.get("field"),
            "operator": condition.get("operator"),
            "value": value,
        })
    conditions.sort(key=lambda item: json.dumps(item, sort_keys=True, default=str))
    return stable_hash({"rule_type": rule.get("rule_type"), "conditions": conditions})


def validation_dataset_version(examples: list[dict]) -> str:
    rows = []
    for example in examples:
        row = {
            "example_id": example.get("example_id"),
            "rule_type": example.get("rule_type"),
            "label": example.get("label"),
            "label_source": example.get("label_source"),
            "observation": example.get("observation") or {},
        }
        rows.append(row)
    rows.sort(key=lambda row: str(row.get("example_id") or stable_hash(row)))
    return stable_hash(rows)


def discovery_candidates(observation: dict) -> set[str]:
    candidates = set()

    # Technology: require identifiable service evidence.
    if any(
        _has_meaningful_value(get_path(observation, field))
        for field in TECHNOLOGY_EVIDENCE_FIELDS
    ):
        candidates.add("technology")

    # Risk: require direct evidence, not merely an exposed port.
    if get_path(observation, "ssl.cert.expired") is True:
        candidates.add("risk")

    versions = get_path(observation, "ssl.versions")
    if isinstance(versions, (str, list)):
        version_values = (
            [versions] if isinstance(versions, str) else versions
        )
        # A leading "-" is a Shodan disable/not-supported marker, not an
        # advertised protocol version. Do not convert it into a weak-TLS signal.
        normalized = {
            _normalize_tls_version(v)
            for v in version_values
            if not str(v).strip().startswith("-")
        }
        if normalized & WEAK_TLS_VERSIONS:
            candidates.add("risk")

    return candidates

def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def stable_hash(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def get_path(document: dict, path: str) -> Any:
    value: Any = document
    for part in path.split("."):
        if isinstance(value, dict):
            value = value.get(part)
        else:
            return None
    return value


def _as_text(value: Any) -> str:
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
    return "" if value is None else str(value)


def validate_rule(rule: dict) -> None:
    if not isinstance(rule, dict):
        raise ValueError("Rule must be an object")
    if rule.get("rule_type") not in ALLOWED_RULE_TYPES:
        raise ValueError("rule_type must be technology or risk")
    conditions = rule.get("conditions")
    if not isinstance(conditions, list) or not 1 <= len(conditions) <= 5:
        raise ValueError("A rule must contain 1-5 conditions")
    for condition in conditions:
        if not isinstance(condition, dict):
            raise ValueError("Each condition must be an object")
        field = condition.get("field")
        operator = condition.get("operator")
        value = condition.get("value")
        if field not in ALLOWED_FIELDS:
            raise ValueError(f"Unsupported evidence field: {field}")
        if operator not in ALLOWED_OPERATORS:
            raise ValueError(f"Unsupported operator: {operator}")
        if value is None or not isinstance(value, (str, int, float, bool, list)):
            raise ValueError("Condition value must be a scalar or list")
        if isinstance(value, str) and len(value) > 256:
            raise ValueError("Condition value exceeds 256 characters")
        if operator == "regex":
            if not isinstance(value, str) or len(value) > 120:
                raise ValueError("Regex must be a string of at most 120 characters")
            # Reject expensive or unsupported constructs. Patterns are anchored by convention.
            if re.search(r"\\[1-9]|\(\?[=!<]|\([^)]*[+*][^)]*\)[+*{]", value):
                raise ValueError("Regex uses an unsupported construct")
            re.compile(value)
        if operator == "in" and (not isinstance(value, list) or len(value) > 30):
            raise ValueError("in operator requires a list of at most 30 values")

    result = rule.get("result")
    if not isinstance(result, dict):
        raise ValueError("Rule result must be an object")
    confidence = result.get("confidence")
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not 0.0 < confidence <= 0.99:
        raise ValueError("result.confidence must be greater than 0 and at most 0.99")
    if rule["rule_type"] == "technology":
        if not result.get("technology") or not result.get("normalized_name") or not result.get("category"):
            raise ValueError("Technology rule requires technology, normalized_name and category")
        normalized_name = str(result["normalized_name"])
        if len(normalized_name) > 100:
            raise ValueError("normalized_name is too long")
        if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", normalized_name):
            raise ValueError("normalized_name must be lowercase kebab-case")
    else:
        if not result.get("type") or not result.get("title") or not result.get("description"):
            raise ValueError("Risk rule requires type, title and description")
        if result.get("severity") not in {"informational", "low", "medium", "high", "critical"}:
            raise ValueError("Unsupported risk severity")


def matches_condition(observation: dict, condition: dict) -> bool:
    actual = get_path(observation, condition["field"])
    if actual is None:
        return False
    expected = condition["value"]
    op = condition["operator"]
    values = actual if isinstance(actual, list) else [actual]
    if op == "equals":
        return any(_as_text(v).casefold() == _as_text(expected).casefold() for v in values)
    if op == "contains":
        needle = _as_text(expected).casefold()
        return any(needle in _as_text(v).casefold() for v in values)
    if op == "prefix":
        needle = _as_text(expected).casefold()
        return any(_as_text(v).casefold().startswith(needle) for v in values)
    if op == "suffix":
        needle = _as_text(expected).casefold()
        return any(_as_text(v).casefold().endswith(needle) for v in values)
    if op == "regex":
        return any(re.search(expected, _as_text(v), flags=re.IGNORECASE) is not None for v in values)
    if op == "in":
        allowed = {_as_text(v).casefold() for v in expected}
        return any(_as_text(v).casefold() in allowed for v in values)
    return False


def rule_matches(observation: dict, rule: dict) -> bool:
    return all(matches_condition(observation, c) for c in rule["conditions"])


def evaluate_rule(rule: dict, examples: list[dict], min_positive: int = 5,
                  min_negative: int = 10, min_precision: float = 0.95,
                  min_recall: float = 0.80) -> dict:
    positives = [e for e in examples if e.get("label") == "positive"]
    negatives = [e for e in examples if e.get("label") == "negative"]
    tp = sum(rule_matches(e["observation"], rule) for e in positives)
    fp = sum(rule_matches(e["observation"], rule) for e in negatives)
    fn = len(positives) - tp
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / len(positives) if positives else 0.0
    enough_data = len(positives) >= min_positive and len(negatives) >= min_negative
    passed = enough_data and precision >= min_precision and recall >= min_recall and fp == 0
    return {
        "positive_samples": len(positives), "negative_samples": len(negatives),
        "true_positive": tp, "false_positive": fp, "false_negative": fn,
        "precision": round(precision, 4), "recall": round(recall, 4),
        "passed": passed,
        "reason": "passed" if passed else "insufficient_labelled_examples" if not enough_data else "metrics_below_threshold",
    }


class LearnedRuleService:
    def __init__(self, db):
        self.db = db
        self.model = os.getenv("OLLAMA_MODEL", "gemma4:e4b")
        self.base_url = os.getenv("OLLAMA_URL", "http://localhost:11434").rstrip("/")
        self.timeout = int(os.getenv("OLLAMA_TIMEOUT", "180"))
        self.min_positive = int(os.getenv("LEARNED_RULE_MIN_POSITIVE", "5"))
        self.min_negative = int(os.getenv("LEARNED_RULE_MIN_NEGATIVE", "10"))
        self.min_precision = float(os.getenv("LEARNED_RULE_MIN_PRECISION", "0.95"))
        self.min_recall = float(os.getenv("LEARNED_RULE_MIN_RECALL", "0.80"))
        self.prompt = (Path(__file__).with_name("prompts") / "learned_rule_system.txt").read_text(encoding="utf-8")

    
    def _call_gemma(self, observation: dict) -> dict:
        import json
        import time
        import urllib.error

        started = time.monotonic()
        endpoint = f"{self.base_url}/api/chat"

        payload = {"observation": observation}

        body = json.dumps({
            "model": self.model,
            "stream": False,
            "keep_alive": "30m",
            "think": False, 
            "messages": [
                {"role": "system", "content": self.prompt},
                {
                    "role": "user",
                    "content": json.dumps(
                        payload,
                        ensure_ascii=False,
                        default=str,
                    ),
                },
            ],
            "format": "json",
            "options": {
                "temperature": 0,
                "num_ctx": 4096,
                "num_predict": 1024,
            },
        }).encode("utf-8")

        request = urllib.request.Request(
            endpoint,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )

        print(
            f"[GEMMA] REQUEST model={self.model} "
            f"endpoint={endpoint} "
            f"observation={observation.get('observation_id')}",
            flush=True,
        )

        try:
            with urllib.request.urlopen(
                request,
                timeout=self.timeout,
            ) as response:
                status = response.status
                content_type = response.headers.get("Content-Type", "")

                raw_body = response.read()

            elapsed = time.monotonic() - started

            print(
                f"[GEMMA] HTTP status={status} "
                f"content_type={content_type} "
                f"bytes={len(raw_body)} "
                f"duration={elapsed:.2f}s",
                flush=True,
            )

        except urllib.error.HTTPError as exc:
            error_body = exc.read().decode("utf-8", errors="replace")

            print(
                f"[GEMMA] HTTP ERROR status={exc.code} "
                f"body={error_body[:1000]!r}",
                flush=True,
            )
            raise RuntimeError(
                f"Ollama HTTP error {exc.code}: {error_body[:500]}"
            ) from exc

        except urllib.error.URLError as exc:
            raise RuntimeError(
                f"Cannot connect to Ollama: {exc.reason}"
            ) from exc

        if not raw_body or not raw_body.strip():
            raise ValueError(
                f"Ollama returned an empty HTTP response. "
                f"Status={status}, Content-Type={content_type}"
            )

        try:
            result = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            preview = raw_body[:1000].decode(
                "utf-8", errors="replace"
            )

            print(
                f"[GEMMA] INVALID HTTP JSON "
                f"preview={preview!r}",
                flush=True,
            )
            raise ValueError(
                "Ollama returned an invalid HTTP JSON response"
            ) from exc

        if not isinstance(result, dict):
            raise ValueError("Ollama response is not a JSON object")

        if result.get("error"):
            raise RuntimeError(
                f"Ollama model error: {result['error']}"
            )

        message = result.get("message")

        if not isinstance(message, dict):
            raise ValueError(
                f"Ollama response has no valid message object. "
                f"Keys={list(result.keys())}"
            )

        content = message.get("content")

        if not isinstance(content, str) or not content.strip():
            raise ValueError(
                f"Gemma returned empty message content. "
                f"Response keys={list(message.keys())}"
            )

        content = content.strip()

        print(
            f"[GEMMA] RESPONSE received "
            f"characters={len(content)} "
            f"done={result.get('done')} "
            f"done_reason={result.get('done_reason')}",
            flush=True,
        )

        try:
            parsed = json.loads(content)

        except json.JSONDecodeError as original_error:
            # Recover a JSON object if Gemma adds surrounding text
            # or Markdown fences despite requesting JSON mode.
            decoder = json.JSONDecoder()
            parsed = None

            for index, char in enumerate(content):
                if char != "{":
                    continue

                try:
                    candidate, _ = decoder.raw_decode(content[index:])
                    if isinstance(candidate, dict):
                        parsed = candidate
                        break
                except json.JSONDecodeError:
                    continue

            if parsed is None:
                print(
                    f"[GEMMA] INVALID GENERATED JSON "
                    f"error={original_error} "
                    f"preview={content[:1000]!r}",
                    flush=True,
                )
                raise ValueError(
                    "Gemma generated invalid JSON: "
                    f"{original_error}"
                ) from original_error

        if not isinstance(parsed, dict):
            raise ValueError(
                "Gemma response must be a JSON object"
            )

        findings = parsed.get("findings", [])
        proposed_rules = parsed.get("proposed_rules", [])

        if not isinstance(findings, list):
            raise ValueError(
                "Gemma response field 'findings' must be a list"
            )

        if not isinstance(proposed_rules, list):
            raise ValueError(
                "Gemma response field 'proposed_rules' must be a list"
            )

        elapsed = time.monotonic() - started

        print(
            f"[GEMMA] SUCCESS "
            f"findings={len(findings)} "
            f"proposed_rules={len(proposed_rules)} "
            f"duration={elapsed:.2f}s",
            flush=True,
        )

        return parsed


    def _active_rule(self, rule_type: str, observation: dict) -> dict | None:
        for rule in self.db.learned_rules.find({"rule_type": rule_type, "status": "active"}).sort("priority", -1):
            try:
                validate_rule(rule)
                if rule_matches(observation, rule):
                    self.db.learned_rules.update_one(
                        {"_id": rule["_id"]},
                        {"$inc": {"statistics.matched_count": 1}, "$set": {"statistics.last_matched_at": utcnow()}},
                    )
                    return rule
            except (ValueError, re.error):
                # Fail closed: a malformed stored rule is never executed.
                self.db.learned_rules.update_one({"_id": rule["_id"]}, {"$set": {"status": "disabled", "disabled_reason": "invalid_rule_schema"}})
        return None

    def _save_proposal(self, proposed: dict, observation: dict) -> dict | None:
        rule = {
            "rule_type": proposed.get("rule_type"),
            "conditions": proposed.get("conditions"),
            "result": proposed.get("result"),
        }
        validate_rule(rule)
        if not rule_matches(observation, rule):
            raise ValueError("Proposed rule does not match its triggering observation")

        conditions_fingerprint = canonical_condition_signature(rule)
        semantic_fingerprint = stable_hash({
            "conditions_fingerprint": conditions_fingerprint,
            "result": rule["result"],
        })

        # Check legacy and new records. Same condition + same result is a duplicate;
        # same condition + different result is a conflict and is not persisted.
        for existing in self.db.learned_rules.find({"rule_type": rule["rule_type"]}):
            try:
                existing_signature = canonical_condition_signature(existing)
            except Exception:
                continue
            if existing_signature != conditions_fingerprint:
                continue
            existing_semantic = stable_hash({
                "conditions_fingerprint": existing_signature,
                "result": existing.get("result", {}),
            })
            if existing_semantic == semantic_fingerprint:
                return self.db.learned_rules.find_one({"_id": existing["_id"]}, {"_id": 0})
            raise ValueError("Conflicting learned rule already exists for equivalent conditions")

        rule_id = "lr-" + semantic_fingerprint[:20]
        examples = list(self.db.rule_validation_examples.find(
            {"rule_type": rule["rule_type"], "label": {"$in": ["positive", "negative"]}},
            {"_id": 0, "example_id": 1, "rule_type": 1, "label": 1,
             "label_source": 1, "observation": 1},
        ).limit(5000))
        metrics = evaluate_rule(
            rule, examples, self.min_positive, self.min_negative,
            self.min_precision, self.min_recall,
        )
        now = utcnow()
        document = {
            **rule,
            "rule_id": rule_id,
            "schema_version": RULE_SCHEMA_VERSION,
            "conditions_fingerprint": conditions_fingerprint,
            "semantic_fingerprint": semantic_fingerprint,
            # Gemma proposals remain pending. Promotion is an explicit operator action.
            "status": "pending_validation",
            "source": "gemma",
            "model": self.model,
            "created_at": now,
            "updated_at": now,
            "validation": {
                **metrics,
                "validated_at": now,
                "dataset_version": validation_dataset_version(examples),
                "eligible_for_activation": bool(metrics["passed"]),
            },
            "statistics": {"matched_count": 0, "last_matched_at": None},
            "trigger_observation_id": observation.get("observation_id"),
        }
        self.db.learned_rules.update_one(
            {"rule_id": rule_id}, {"$setOnInsert": document}, upsert=True
        )
        return self.db.learned_rules.find_one({"rule_id": rule_id}, {"_id": 0})

    def backfill_discovery_fingerprints(self, limit: int | None = None) -> dict:
        """Make discovery records written by the earlier schema reusable by evidence hash."""
        query = {"fingerprint": {"$exists": False}, "observation_id": {"$exists": True},
                 "domain": {"$in": ["technology", "risk"]}}
        cursor = self.db.llm_discovery_findings.find(query)
        if limit:
            cursor = cursor.limit(limit)
        migrated = 0
        skipped = 0
        for record in cursor:
            observation_query = {"observation_id": record.get("observation_id")}
            if record.get("source"):
                observation_query["source"] = record["source"]
            observation = self.db.observations.find_one(observation_query, {"_id": 0})
            if not observation:
                skipped += 1
                continue
            domain = record["domain"]
            fingerprint = self._discovery_fingerprint(observation, domain)
            self.db.llm_discovery_findings.update_one(
                {"discovery_id": record["discovery_id"]},
                {"$set": {"fingerprint": fingerprint, "fingerprint_version": 1,
                          "prompt_version": record.get("prompt_version", 1),
                          "source": observation.get("source"),
                          "migrated_at": utcnow()}},
            )
            migrated += 1
        return {"migrated": migrated, "skipped_missing_observation": skipped}

    def _domain_evidence(self, observation: dict, domain: str) -> dict:
        fields = TECHNOLOGY_EVIDENCE_FIELDS if domain == "technology" else (
            "ssl.cert.expired", "ssl.versions"
        )
        return {
            field: get_path(observation, field)
            for field in fields
            if _has_meaningful_value(get_path(observation, field))
        }

    def _discovery_fingerprint(self, observation: dict, domain: str) -> str:
        return stable_hash({
            "fingerprint_version": 1,
            "domain": domain,
            "evidence": self._domain_evidence(observation, domain),
        })

    def _queue_discovery(self, observation: dict, domain: str) -> str:
        fingerprint = self._discovery_fingerprint(observation, domain)
        job_id = stable_hash({"fingerprint": fingerprint, "domain": domain})
        now = utcnow()
        self.db.llm_discovery_queue.update_one(
            {"job_id": job_id, "status": "failed"},
            {"$set": {"status": "pending", "attempts": 0, "next_attempt_at": now,
                      "last_error": None, "locked_until": None}},
        )
        self.db.llm_discovery_queue.update_one(
            {"job_id": job_id},
            {"$setOnInsert": {
                "job_id": job_id,
                "fingerprint": fingerprint,
                "domain": domain,
                "source": observation.get("source"),
                "observation_id": observation.get("observation_id"),
                "session_id": observation.get("session_id"),
                "status": "pending",
                "attempts": 0,
                "created_at": now,
                "next_attempt_at": now,
                "locked_until": None,
                "worker_id": None,
            }},
            upsert=True,
        )
        return job_id

    def process_unhandled(self, observation: dict, technology_handled: bool,
                          risk_handled: bool) -> dict:
        """Apply active rules and enqueue cache misses; never wait for Gemma."""
        result = {
            "technologies": [], "insights": [], "discovery_findings": [],
            "discovery_eligible_domains": 0, "discovery_skipped": False,
            "discovery_cache_hits": 0, "discovery_jobs_queued": 0,
            "llm_called": False, "rules_proposed": 0, "rules_activated": 0,
        }
        unresolved = set()
        if not technology_handled:
            rule = self._active_rule("technology", observation)
            if rule:
                item = dict(rule["result"])
                version = item.get("version")
                result["technologies"].append({
                    **item, "detection_methods": ["learned_rule"],
                    "detected_values": [], "versions": [version] if version else [],
                    "version": version,
                })
            else:
                unresolved.add("technology")
        if not risk_handled:
            rule = self._active_rule("risk", observation)
            if rule:
                r = rule["result"]
                result["insights"].append({
                    "insight_id": f"learned:{observation.get('observation_id')}:{r['type']}",
                    "account_id": None, "asset_ip": (observation.get("asset") or {}).get("ip"),
                    "observation_id": observation.get("observation_id"),
                    "type": r["type"], "severity": r["severity"], "title": r["title"],
                    "description": r["description"], "confidence": r["confidence"],
                    "status": "potential", "observed_at": observation.get("observed_at"),
                    "analyzer": "learned_rule", "evidence": {"learned_rule_id": rule["rule_id"]},
                })
            else:
                unresolved.add("risk")

        eligible = unresolved & discovery_candidates(observation)
        result["discovery_eligible_domains"] = len(eligible)
        if not eligible:
            result["discovery_skipped"] = bool(unresolved)
            return result

        for domain in sorted(eligible):
            fingerprint = self._discovery_fingerprint(observation, domain)
            cached = self.db.llm_discovery_findings.find_one({
                "fingerprint": fingerprint,
                "domain": domain,
                "status": {"$in": ["unvalidated", "validated", "rejected", "completed"]},
            }, {"_id": 0})
            if cached:
                # Link the reused candidate to this observation for audit/UI visibility.
                # It remains a discovery candidate, never a production detection.
                self.db.llm_discovery_findings.update_many(
                    {"fingerprint": fingerprint, "domain": domain,
                     "status": {"$in": ["unvalidated", "validated", "rejected"]}},
                    {"$addToSet": {"reused_by_observation_ids": observation.get("observation_id")}},
                )
                result["discovery_cache_hits"] += 1
                continue
            job_id = self._queue_discovery(observation, domain)
            result["discovery_jobs_queued"] += 1
        return result

    def process_discovery_job(self, job: dict) -> dict:
        """Run Gemma for one claimed queue job and persist discoveries separately."""
        observation = self.db.observations.find_one({
            "source": job.get("source"),
            "observation_id": job.get("observation_id"),
        }, {"_id": 0})
        if not observation:
            raise ValueError("Queued observation no longer exists")
        domain = job["domain"]
        compact_observation = {"observation_id": observation.get("observation_id")}
        for field, value in self._domain_evidence(observation, domain).items():
            cursor = compact_observation
            parts = field.split(".")
            for part in parts[:-1]:
                cursor = cursor.setdefault(part, {})
            cursor[parts[-1]] = value
        parsed = self._call_gemma(compact_observation)
        saved = 0
        for finding in parsed.get("findings", []):
            if finding.get("domain") != domain or finding.get("evidence_field") not in ALLOWED_FIELDS:
                continue
            evidence = finding.get("evidence")
            if not evidence or len(str(evidence)) > 500:
                continue
            actual = get_path(observation, finding["evidence_field"])
            if actual is None or str(evidence).casefold() not in _as_text(actual).casefold():
                continue
            if domain == "technology":
                candidate = finding.get("technology") or {}
                if not all(candidate.get(k) for k in ("technology", "normalized_name", "category")):
                    continue
            else:
                candidate = finding.get("risk") or {}
                if not all(candidate.get(k) for k in ("type", "title", "description", "severity")):
                    continue
                if candidate.get("severity") not in {"informational", "low", "medium", "high", "critical"}:
                    continue
            try:
                confidence = float(candidate.get("confidence", 0.7))
            except (TypeError, ValueError):
                confidence = 0.7
            candidate = {**candidate, "confidence": min(max(confidence, 0.0), 0.90)}
            doc = {
                "discovery_id": stable_hash({"fingerprint": job["fingerprint"], "field": finding["evidence_field"], "evidence": str(evidence)}),
                "fingerprint": job["fingerprint"], "fingerprint_version": 1,
                "domain": domain, "observation_id": observation.get("observation_id"),
                "source": observation.get("source"), "evidence_field": finding["evidence_field"],
                "evidence": str(evidence), "candidate": candidate,
                "model": self.model, "prompt_version": 1, "status": "unvalidated",
                "created_at": utcnow(),
            }
            self.db.llm_discovery_findings.update_one(
                {"discovery_id": doc["discovery_id"]}, {"$setOnInsert": doc}, upsert=True
            )
            saved += 1

        for proposed in parsed.get("proposed_rules", []):
            if proposed.get("rule_type") != domain:
                continue
            try:
                self._save_proposal(proposed, observation)
            except (ValueError, re.error, TypeError):
                continue
        # A completed marker caches negative results too, preventing repeated
        # inference for identical evidence when Gemma found no candidate.
        marker_id = stable_hash({"fingerprint": job["fingerprint"], "result": "completed"})
        self.db.llm_discovery_findings.update_one(
            {"discovery_id": marker_id},
            {"$setOnInsert": {
                "discovery_id": marker_id, "fingerprint": job["fingerprint"],
                "fingerprint_version": 1, "domain": domain, "status": "completed",
                "candidate_count": saved, "model": self.model, "prompt_version": 1,
                "created_at": utcnow(),
            }}, upsert=True,
        )
        return {"findings_saved": saved, "domain": domain, "observation_id": observation.get("observation_id")}

    def run_queue_worker(self, worker_id: str, poll_seconds: float = 1.0,
                         max_jobs: int | None = None, stop_event=None,
                         lease_seconds: int = 600) -> None:
        """Continuously claim jobs and recover expired worker leases.

        Queue timestamps intentionally use two representations already used by
        this project: next_attempt_at is an ISO-8601 string, while locked_until
        is a Unix epoch number. Keep comparisons type-consistent.
        """
        processed = 0
        print(f"[DISCOVERY] Worker {worker_id} started; poll={poll_seconds}s, lease={lease_seconds}s", flush=True)

        while max_jobs is None or processed < max_jobs:
            if stop_event is not None and stop_event.is_set():
                print("[DISCOVERY] Stop requested; exiting queue loop", flush=True)
                break

            now_iso = utcnow()
            now_epoch = time.time()
            # Atomic claim: either a due pending job, or a processing job whose
            # numeric lease expired. This also recovers jobs abandoned by crashes.
            job = self.db.llm_discovery_queue.find_one_and_update(
                {"$or": [
                    {"status": "pending", "$or": [
                        {"next_attempt_at": {"$exists": False}},
                        {"next_attempt_at": None},
                        {"next_attempt_at": {"$lte": now_iso}},
                    ]},
                    {"status": "processing", "locked_until": {"$lte": now_epoch}},
                ]},
                {"$set": {
                    "status": "processing",
                    "worker_id": worker_id,
                    "locked_until": now_epoch + max(30, lease_seconds),
                    "started_at": now_iso,
                    "updated_at": now_iso,
                }, "$inc": {"attempts": 1}},
                sort=[("created_at", 1)],
                return_document=True,
            )

            if not job:
                if max_jobs is not None:
                    print("[DISCOVERY] No eligible jobs remaining", flush=True)
                    break
                time.sleep(max(0.2, poll_seconds))
                continue

            job_id = job.get("job_id", str(job.get("_id", "unknown")))
            observation_id = job.get("observation_id", "unknown")
            attempt = int(job.get("attempts", 1))
            started = time.monotonic()
            print(
                f"[DISCOVERY] CLAIMED job={job_id} observation={observation_id} "
                f"attempt={attempt} worker={worker_id}", flush=True
            )

            try:
                outcome = self.process_discovery_job(job)
                duration = time.monotonic() - started
                result = self.db.llm_discovery_queue.update_one(
                    {"job_id": job.get("job_id"), "worker_id": worker_id,
                     "status": "processing"},
                    {"$set": {
                        "status": "completed",
                        "completed_at": utcnow(),
                        "updated_at": utcnow(),
                        "outcome": outcome,
                        "locked_until": None,
                        "worker_id": None,
                    }, "$unset": {"last_error": "", "next_attempt_at": ""}},
                )
                if result.modified_count:
                    print(
                        f"[DISCOVERY] COMPLETED job={job_id} observation={observation_id} "
                        f"duration={duration:.2f}s outcome={outcome}", flush=True
                    )
                else:
                    print(
                        f"[DISCOVERY] WARNING job={job_id} result was processed but queue "
                        "ownership changed before completion update", flush=True
                    )
                self._refresh_session_discovery_status(job.get("session_id"))

            except Exception as exc:
                duration = time.monotonic() - started
                terminal = attempt >= 4
                retry_at = datetime.fromtimestamp(
                    time.time() + min(300, 2 ** attempt * 10), timezone.utc
                ).isoformat()
                result = self.db.llm_discovery_queue.update_one(
                    {"job_id": job.get("job_id"), "worker_id": worker_id,
                     "status": "processing"},
                    {"$set": {
                        "status": "failed" if terminal else "pending",
                        "last_error": f"{type(exc).__name__}: {exc}"[:1000],
                        "locked_until": None,
                        "worker_id": None,
                        "updated_at": utcnow(),
                        "next_attempt_at": retry_at,
                    }},
                )
                print(
                    f"[DISCOVERY] {'FAILED' if terminal else 'RETRY'} job={job_id} "
                    f"observation={observation_id} attempt={attempt} "
                    f"duration={duration:.2f}s error={type(exc).__name__}: {exc}",
                    flush=True,
                )
                if result.modified_count:
                    self._refresh_session_discovery_status(job.get("session_id"))

            processed += 1

        print(f"[DISCOVERY] Worker {worker_id} stopped; jobs handled this run={processed}", flush=True)

    def _refresh_session_discovery_status(self, session_id: str | None) -> None:
        if not session_id:
            return
        active = self.db.llm_discovery_queue.count_documents({
            "session_id": session_id, "status": {"$in": ["pending", "processing"]}
        })
        failed = self.db.llm_discovery_queue.count_documents({
            "session_id": session_id, "status": "failed"
        })
        status = "pending" if active else ("partial" if failed else "completed")
        self.db.ingestion_sessions.update_one(
            {"session_id": session_id},
            {"$set": {"discovery_status": status, "discovery_updated_at": utcnow()}},
        )
