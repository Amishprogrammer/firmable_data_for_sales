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
from typing import Any, List, Dict, Optional, Set

RULE_SCHEMA_VERSION = 1
ALLOWED_RULE_TYPES = {"technology", "risk"}
ALLOWED_OPERATORS = {"equals", "contains", "prefix", "suffix", "regex", "in"}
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
                   min_negative: int = 10, min_precision: float = 0.95) -> dict:
    # Implementation of evaluate_rule
    # ...
    pass


class LearnedRuleService:
    """Service for managing and applying discovered rules."""

    def __init__(self, db, stream_service):
        """
        Initialize the LearnedRuleService.

        Args:
            db: The MongoDB database object.
            stream_service: The StreamService instance for Redis interactions.
        """
        self.db = db
        self.stream_service = stream_service

    def run_queue_worker(
        self, 
        worker_id: str, 
        poll_seconds: float, 
        max_jobs: Optional[int], 
        lease_seconds: int
    ) -> None:
        """
        Consumer loop that processes new rule discovery requests from Redis Streams.
        """
        log(f"Worker {worker_id} started consuming from stream")
        
        while True:
            # consume_messages returns a list of results, each containing (stream_name, messages)
            results = self.stream_service.consume_messages(
                worker_id=worker_id
            )

            for stream_name, messages in results.items():
                for message_id, msg_dict in messages:
                    try:
                        msg_type = msg_dict.get("type")
                        msg_data = json.loads(msg_dict.get("data", "{}"))

                        if not msg_type:
                            continue

                        log(f"Processing {msg_type} discovery request: {message_id}")

                        if msg_type == "discovery_request":
                            # Handle discovery request
                            # This typically involves running LLM-based discovery logic 
                            # or processing a batch of records.
                            self._process_discovery_request(msg_data)

                        # Acknowledge the message
                        self.stream_service.acknowledge(
                            message_id=message_id
                        )
                        log(f"Successfully acknowledged and processed {message_id}")

                    except Exception as e:
                        log(f"Error processing message {message_id}: {e}", "ERROR")
                        # In a real scenario, we might want to handle retries or 
                        # move to a Dead Letter Queue here.

            time.sleep(poll_seconds)

    def _process_discovery_request(self, data: dict) -> None:
        """Actual logic for processing discovery."""
        # Placeholder for discovery logic
        pass

    def backfill_discovery_fingerprints(self) -> str:
        """Backfill logic for old records."""
        # Placeholder
        return "backfill_complete"


def log(message: str, level: str = "INFO") -> None:
    timestamp = datetime.now().astimezone().isoformat(timespec="seconds")
    print(f"[{timestamp}] [{level}] {message}", flush=True)

if __name__ == "__main__":
    # Example entry point for testing
    pass
