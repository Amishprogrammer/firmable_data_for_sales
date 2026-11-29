#!/usr/bin/env python3
"""Standalone, read-only Gemma evaluation runner. No MongoDB writes."""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import statistics
import time
import urllib.error
import urllib.request
from pathlib import Path
from firmable_intelligence.firmable.vector_service import VectorService

PACKAGE_VERSION = "6.2.0"
DEFAULT_MODEL = "gemma4:e4b"
DEFAULT_OLLAMA_URL = "http://localhost:11434"
PROMPT_FILES = {
    "technology": "technology_system.txt",
    "insight": "insight_system.txt",
    "verifier": "verifier_system.txt",
}
PROMPT_VERSIONS = {
    "technology": "technology_v6.2",
    "insight": "insight_v6.2",
    "verifier": "verifier_v3.2",
}
SCHEMA_FILES = {
    "technology": "technology.schema.json",
    "insight": "insight.schema.json",
    "verifier": "verifier.schema.json",
}
GENERIC_TECH_LABELS = {
    "http", "https", "tls", "ssl", "tcp", "udp", "ssh", "ftp", "smtp",
    "dns", "http/1.1", "http/2", "http/3", "unknown", "web", "server",
    "application", "service", "internet", "ip", "ipv4", "ipv6",
}
PROTOCOL_VERSION_LABELS = GENERIC_TECH_LABELS | {
    "http/1.0", "http/1.1", "http/2.0", "tls1.2", "tls1.3",
    "tls 1.2", "tls 1.3", "https://", "http://",
}


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def stable_id(prefix: str, value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return f"{prefix}-{sha256_text(raw)[:16]}"


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def load_records(path: Path) -> list[dict]:
    payload = load_json(path)
    if isinstance(payload, list):
        records = payload
    elif isinstance(payload, dict):
        records = payload.get("matches", payload.get("records", []))
    else:
        raise ValueError("Input must be a JSON array or an object containing matches/records")
    if not isinstance(records, list):
        raise ValueError("Input matches/records must be an array")
    return [r for r in records if isinstance(r, dict)]


def compact_record(record: dict, max_chars: int = 18000) -> dict:
    """Keep source evidence useful to the model while bounding prompt size."""
    preferred = [
        "ip_str", "ip", "port", "transport", "timestamp", "hostnames",
        "domains", "org", "isp", "asn", "location", "product", "version",
        "cpe", "tags", "vulns", "opts", "data", "http", "ssl", "ssh",
        "ftp", "smtp", "dns", "cloud", "os", "module", "account_id",
    ]
    compact = {k: record[k] for k in preferred if k in record}
    # Preserve other top-level fields only if compact evidence is sparse.
    if len(compact) < 4:
        compact = record
    serialized = json.dumps(compact, ensure_ascii=False, default=str)
    if len(serialized) > max_chars:
        # Keep structured metadata and truncate only long banner/data fields.
        compact = dict(compact)
        for key in ("data",):
            if isinstance(compact.get(key), str):
                compact[key] = compact[key][:6000] + " [TRUNCATED]"
        for key in ("http", "ssl", "ssh", "opts"):
            if key in compact:
                raw = json.dumps(compact[key], ensure_ascii=False, default=str)
                if len(raw) > 5000:
                    compact[key] = raw[:5000] + " [TRUNCATED]"
    return compact


def ollama_chat(base_url: str, model: str, system: str, user: str,
                schema: dict, timeout: int = 180) -> tuple[dict, float]:
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "stream": False,
        "format": schema,
        "options": {"temperature": 0, "num_ctx": 16384},
    }
    req = urllib.request.Request(
        base_url.rstrip("/") + "/api/chat",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    started = time.perf_counter()
    with urllib.request.urlopen(req, timeout=timeout) as response:
        body = json.loads(response.read().decode("utf-8"))
    elapsed = time.perf_counter() - started
    content = body.get("message", {}).get("content", "")
    try:
        parsed = json.loads(content)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Model returned invalid JSON: {content[:500]}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("Model response root must be a JSON object")
    return parsed, elapsed


def call_with_repair(base_url: str, model: str, system: str, user: str,
                     schema: dict, timeout: int = 180) -> tuple[dict, float, int]:
    total = 0.0
    first_error = None
    for attempt in range(2):
        try:
            parsed, elapsed = ollama_chat(base_url, model, system, user, schema, timeout)
            total += elapsed
            validate_schema_shape(parsed, schema)
            return parsed, total, attempt
        except Exception as exc:
            if attempt:
                raise
            first_error = str(exc)
            # The second call is explicitly a repair request under the same schema.
            user = (
                user + "\n\nREPAIR REQUIRED: Your previous response failed the output "
                "contract. Return only a corrected JSON object matching the supplied "
                "JSON Schema. Validation error: " + first_error[:1200]
            )
    raise RuntimeError("Unreachable")


def validate_schema_shape(obj: dict, schema: dict) -> None:
    required = schema.get("required", [])
    missing = [k for k in required if k not in obj]
    if missing:
        raise ValueError(f"Missing required keys: {missing}")
    props = schema.get("properties", {})
    for key, spec in props.items():
        if key not in obj:
            continue
        value = obj[key]
        typ = spec.get("type")
        if typ == "array" and not isinstance(value, list):
            raise ValueError(f"{key} must be an array")
        if typ == "string" and not isinstance(value, str):
            raise ValueError(f"{key} must be a string")
        if typ == "boolean" and not isinstance(value, bool):
            raise ValueError(f"{key} must be a boolean")
    # Required candidate fields are validated locally too.
    for collection in ("candidates", "decisions"):
        if collection in obj and isinstance(obj[collection], list):
            item_schema = props.get(collection, {}).get("items", {})
            item_required = item_schema.get("required", [])
            for index, item in enumerate(obj[collection]):
                if not isinstance(item, dict):
                    raise ValueError(f"{collection}[{index}] must be an object")
                absent = [k for k in item_required if k not in item]
                if absent:
                    raise ValueError(f"{collection}[{index}] missing {absent}")


def is_ip_or_domain(value: str, observed_names: set[str]) -> bool:
    text = value.strip().lower().rstrip(".")
    if not text:
        return True
    if text in observed_names:
        return True
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        pass
    if "://" in text or "/" in text or " " in text:
        return True
    # FQDN-like labels are not product/technology names.
    if re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}", text):
        return True
    return False


def validate_technology_semantics(result: dict, record: dict) -> tuple[list[dict], list[dict]]:
    observed = set()
    for field in ("hostnames", "domains"):
        values = record.get(field, [])
        if isinstance(values, str):
            values = [values]
        if isinstance(values, list):
            observed.update(str(v).lower().rstrip(".") for v in values)
    ip = record.get("ip_str") or record.get("ip")
    if ip:
        observed.add(str(ip).lower())
    accepted, rejected = [], []
    for candidate in result.get("candidates", []):
        name = str(candidate.get("canonical_name", "")).strip()
        version = str(candidate.get("version") or "").strip().lower()
        reason = None
        if name.lower() in GENERIC_TECH_LABELS:
            reason = "generic_protocol_or_service_label"
        elif is_ip_or_domain(name, observed):
            reason = "host_domain_or_ip_is_not_a_technology"
        elif version in PROTOCOL_VERSION_LABELS:
            reason = "protocol_label_is_not_a_product_version"
        if reason:
            rejected.append({
                "candidate": candidate,
                "validation_status": "rejected",
                "validation_reason": reason,
            })
        else:
            id_payload = {k: v for k, v in candidate.items() if k != "candidate_id"}
            candidate["candidate_id"] = stable_id("tech", {"record": ip, "candidate": id_payload})
            accepted.append(candidate)
    return accepted, rejected


def _walk_values(value):
    if isinstance(value, dict):
        for key, child in value.items():
            yield str(key).lower(), child
            yield from _walk_values(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk_values(child)
    elif isinstance(value, str):
        yield "", value


def contains_tls_403_only(record: dict, candidate: dict) -> bool:
    """Detect modern TLS plus HTTP 403/challenge when the candidate alleges only that."""
    flattened = list(_walk_values(record))
    text = json.dumps(record, ensure_ascii=False, default=str).lower()
    tls_tokens = ("tlsv1.3", "tls 1.3", "tls1.3", "tls13")
    has_tls13 = any(any(token in str(value).lower() for token in tls_tokens)
                    for _, value in flattened) or any(token in text for token in tls_tokens)
    has_403 = any(
        (key in {"status", "status_code", "statuscode"} and str(value) == "403")
        or (isinstance(value, str) and re.search(r"\\b403\\b", value))
        for key, value in flattened
    )
    has_403 = has_403 or bool(re.search(r'"(?:status|status_code)"\\s*:\\s*403', text))
    candidate_text = " ".join(str(candidate.get(k, "")) for k in
                              ("title", "description", "rationale", "finding",
                               "observation", "interpretation")).lower()
    describes_only = any(term in candidate_text for term in
                         ("tls", "http 403", "access denied", "challenge", "connection analysis"))
    has_other_issue = any(term in candidate_text for term in
                          ("expired certificate", "hostname mismatch", "weak cipher",
                           "obsolete protocol", "certificate validation failed",
                           "cleartext", "authentication bypass", "known cve",
                           "deprecated tls", "tls 1.0", "tls 1.1", "tls 1.2"))
    return has_tls13 and has_403 and describes_only and not has_other_issue


def build_verifier_pairs(candidates: list[dict], source_by_candidate_id: dict) -> list[dict]:
    """Build verifier input with the exact source record paired to each candidate."""
    pairs = []
    for candidate in candidates:
        cid = str(candidate.get("candidate_id", ""))
        source = source_by_candidate_id.get(cid)
        if not isinstance(source, dict) or not source:
            raise ValueError(f"Missing source observation for candidate_id={cid}")
        pairs.append({"candidate": candidate, "source_observation": source})
    return pairs

def validate_insight_semantics(result: dict, record: dict) -> tuple[list[dict], list[dict]]:
    accepted, rejected = [], []
    for candidate in result.get("candidates", []):
        # IDs are assigned locally; never trust model-generated evidence/source IDs.
        id_payload = {k: v for k, v in candidate.items() if k != "candidate_id"}
        candidate["candidate_id"] = stable_id(
            "insight", {"record": record.get("ip_str") or record.get("ip"), "candidate": id_payload}
        )
        if contains_tls_403_only(record, candidate):
            rejected.append({
                "candidate": candidate,
                "validation_status": "rejected",
                "validation_reason": "non_actionable_tls_1_3_and_http_403_only",
            })
        else:
            accepted.append(candidate)
    return accepted, rejected


def verifier_semantic_errors(result: dict, submitted_ids: set[str]) -> list[str]:
    errors = []
    returned_ids = [str(d.get("candidate_id", "")) for d in result.get("decisions", [])]
    if len(returned_ids) != len(set(returned_ids)):
        errors.append("duplicate_candidate_ids")
    unknown = sorted(set(returned_ids) - submitted_ids)
    missing = sorted(submitted_ids - set(returned_ids))
    if unknown:
        errors.append("unknown_candidate_ids:" + ",".join(unknown))
    if missing:
        errors.append("missing_candidate_ids:" + ",".join(missing))
    for decision in result.get("decisions", []):
        cid = str(decision.get("candidate_id", ""))
        obs = decision.get("observation_supported")
        interp = decision.get("interpretation_supported")
        business = decision.get("business_relevance_supported")
        verdict = decision.get("decision")
        reasons = decision.get("rejection_reasons", [])
        if verdict == "accept" and not (obs is True and interp is True and business is True):
            errors.append(f"{cid}:accept_requires_all_three_true")
        if verdict == "reject" and (obs is not False and interp is not False):
            errors.append(f"{cid}:reject_requires_observation_or_interpretation_failure")
        if verdict == "defer" and (obs is not True or interp is not True or business is not False):
            errors.append(f"{cid}:defer_requires_supported_observation_and_interpretation_but_unresolved_business_relevance")
        if verdict == "reject" and not reasons:
            errors.append(f"{cid}:reject_requires_rejection_reason")
        if verdict not in {"accept", "reject", "defer"}:
            errors.append(f"{cid}:invalid_decision")
    return errors



def eligible_verifier_decisions(result: dict, submitted_ids: set[str]) -> dict[str, dict]:
    """Return decisions only when the entire verifier batch passes identity and logic checks."""
    if verifier_semantic_errors(result, submitted_ids):
        return {}
    return {str(d["candidate_id"]): d for d in result.get("decisions", [])}



def main() -> int:
    parser = argparse.ArgumentParser(description="Firmable Gemma prompt evaluation (read-only)")
    parser.add_argument("input", type=Path)
    parser.add_argument("--limit", type=int, default=10)
    parser.add_argument("--output", type=Path, default=Path("results_v6_2"))
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--ollama-url", default=DEFAULT_OLLAMA_URL)
    parser.add_argument("--timeout", type=int, default=180)
    args = parser.parse_args()

    here = Path(__file__).resolve().parent
    prompts = {k: (here / "prompts" / v).read_text(encoding="utf-8")
               for k, v in PROMPT_FILES.items()}
    schemas = {k: load_json(here / "schemas" / v) for k, v in SCHEMA_FILES.items()}
    vector_service = VectorService()
    prompt_hashes = {k: sha256_text(v) for k, v in prompts.items()}
    records = load_records(args.input)[:args.limit]
    args.output.mkdir(parents=True, exist_ok=True)

    tech_candidates, insight_candidates = [], []
    source_by_candidate_id = {}
    tech_results, insight_results, verification_results = [], [], []
    rejected_tech, rejected_insights, errors = [], [], []
    durations = []
    tech_calls = insight_calls = repair_calls = 0

    for index, record in enumerate(records, 1):
        print(f"Processing record {index}/{len(records)}", flush=True)
        compact = compact_record(record)
        record_id = stable_id("record", compact)
        
        # Retrieve RAG context
        rule_context = ""
        account_context = ""
        if record_id:
            rules_res = vector_service.query_rules(str(compact))
            if "documents" in rules_res:
                rule_context = "\n".join(rules_res["documents"])
            
            if "account_id" in compact:
                ctx_res = vector_service.query_context(compact["account_id"], str(compact))
                if "documents" in ctx_res:
                    account_context = "\n".join(ctx_res["documents"])

        for kind, store, rejected_store in (
            ("technology", tech_candidates, rejected_tech),
            ("insight", insight_candidates, rejected_insights),
        ):
            try:
                # Inject context into the prompt
                prompt_template = prompts[kind]
                if kind == "technology" and rule_context:
                    prompt_template = f"RULES CONTEXT:\n{rule_context}\n\n{prompt_template}"
                if kind == "insight" and account_context:
                    prompt_template = f"ACCOUNT CONTEXT:\n{account_context}\n\n{prompt_template}"
                
                user = (
                    "Analyze this single Shodan host observation. record_id=" + record_id +
                    "\nSOURCE_OBSERVATION_JSON:\n" +
                    json.dumps(compact, ensure_ascii=False, default=str)
                )
                result, elapsed, repairs = call_with_repair(
                    args.ollama_url, args.model, prompt_template, user, schemas[kind], args.timeout
                )
                durations.append(elapsed)
                repair_calls += repairs
                if kind == "technology":


                # ... (rest of the code)

                    tech_calls += 1
                    valid, rejected = validate_technology_semantics(result, compact)
                    store.extend(valid)
                    rejected_store.extend([{**r, "record_id": record_id} for r in rejected])
                    tech_results.append({"record_id": record_id, "result": result,
                                         "accepted_candidates": valid, "rejected_candidates": rejected})
                else:
                    insight_calls += 1
                    valid, rejected = validate_insight_semantics(result, compact)
                    for candidate in valid:
                        source_by_candidate_id[str(candidate["candidate_id"])] = compact
                    store.extend(valid)
                    rejected_store.extend([{**r, "record_id": record_id} for r in rejected])
                    insight_results.append({"record_id": record_id, "result": result,
                                            "accepted_candidates": valid, "rejected_candidates": rejected})
            except Exception as exc:
                errors.append({"record_id": record_id, "stage": kind, "error": str(exc)[:2000]})

    # Verify only the insight candidates that survived deterministic semantic filtering.
    decisions_by_id = {}
    batch_size = 12
    for start in range(0, len(insight_candidates), batch_size):
        batch = insight_candidates[start:start + batch_size]
        submitted_ids = {str(c["candidate_id"]) for c in batch}
        try:
            pairs = build_verifier_pairs(batch, source_by_candidate_id)
            user = (
                "Verify these candidate/source pairs. Return exactly one decision for every "
                "candidate_id, copying the candidate_id verbatim. Do not use evidence IDs as "
                "candidate IDs.\nCANDIDATE_OBSERVATION_PAIRS:\n" +
                json.dumps(pairs, ensure_ascii=False, default=str)
            )
            result, elapsed, repairs = call_with_repair(
                args.ollama_url, args.model, prompts["verifier"], user,
                schemas["verifier"], args.timeout
            )
            durations.append(elapsed)
            repair_calls += repairs
            problems = verifier_semantic_errors(result, submitted_ids)
            if problems:
                # One explicit semantic repair attempt.
                repair_user = user + "\n\nSEMANTIC VALIDATION FAILED: " + "; ".join(problems) + (
                    "\nReturn one decision per submitted candidate. Preserve exact candidate_id. "
                    "Decision rules: accept only if all three support booleans are true; reject "
                    "if observation or interpretation is false; defer if business relevance "
                    "is unresolved. Reject requires at least one rejection reason."
                )
                result, elapsed2, repairs2 = call_with_repair(
                    args.ollama_url, args.model, prompts["verifier"], repair_user,
                    schemas["verifier"], args.timeout
                )
                durations.append(elapsed2)
                repair_calls += 1 + repairs2
                problems = verifier_semantic_errors(result, submitted_ids)
            # Fail closed: if the batch still has any identity/logic errors after repair,
            # none of its decisions are eligible to accept or reject candidates.
            eligible = eligible_verifier_decisions(result, submitted_ids) if not problems else {}
            for cid, decision in eligible.items():
                if cid not in decisions_by_id:
                    decisions_by_id[cid] = decision
            verification_results.append({
                "submitted_candidate_ids": sorted(submitted_ids),
                "result": result,
                "semantic_validation_errors": problems,
                "validation_passed": not problems,
            })
            if problems:
                errors.append({"stage": "verifier_semantics", "candidate_ids": sorted(submitted_ids),
                               "error": "; ".join(problems)})
        except Exception as exc:
            errors.append({"stage": "verifier", "error": str(exc)[:2000]})

    # Persist only validated verifier decisions; unresolved/mismatched candidates remain unaccepted.
    accepted_insights, deferred_insights, rejected_by_verifier = [], [], []
    for candidate in insight_candidates:
        decision = decisions_by_id.get(str(candidate["candidate_id"]))
        if not decision:
            deferred_insights.append({**candidate, "verification_status": "unverified"})
        elif decision.get("decision") == "accept" and all(
            decision.get(k) is True for k in
            ("observation_supported", "interpretation_supported", "business_relevance_supported")
        ):
            accepted_insights.append({**candidate, "verification": decision})
        elif decision.get("decision") == "reject" and (
            decision.get("observation_supported") is False or
            decision.get("interpretation_supported") is False
        ):
            rejected_by_verifier.append({**candidate, "verification": decision})
        else:
            deferred_insights.append({**candidate, "verification": decision})

    def write_jsonl(name: str, rows: list):
        with (args.output / name).open("w", encoding="utf-8") as f:
            for row in rows:
                f.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")

    write_jsonl("technology_candidates.jsonl", tech_candidates)
    write_jsonl("insight_candidates.jsonl", insight_candidates)
    write_jsonl("technology_results.jsonl", tech_results)
    write_jsonl("insight_results.jsonl", insight_results)
    write_jsonl("verification_results.jsonl", verification_results)
    write_jsonl("technology_rejected.jsonl", rejected_tech)
    write_jsonl("insight_rejected.jsonl", rejected_insights)
    write_jsonl("accepted_insights.jsonl", accepted_insights)
    write_jsonl("deferred_insights.jsonl", deferred_insights)
    write_jsonl("verifier_rejected_insights.jsonl", rejected_by_verifier)
    write_jsonl("errors.jsonl", errors)

    report = {
        "package_version": PACKAGE_VERSION,
        "input": str(args.input),
        "model": args.model,
        "records_evaluated": len(records),
        "technology_calls": tech_calls,
        "insight_calls": insight_calls,
        "verification_batches": len(verification_results),
        "technology_candidates": len(tech_candidates),
        "technology_rejected_by_semantics": len(rejected_tech),
        "insight_candidates": len(insight_candidates),
        "insight_rejected_by_semantics": len(rejected_insights),
        "verification_decisions": {
            "accept": len(accepted_insights),
            "defer_or_unverified": len(deferred_insights),
            "reject": len(rejected_by_verifier),
        },
        "verifier_validation_failures": sum(not r["validation_passed"] for r in verification_results),
        "errors": len(errors),
        "repair_calls": repair_calls,
        "mean_call_seconds": round(statistics.mean(durations), 3) if durations else None,
        "total_model_seconds": round(sum(durations), 3),
        "prompt_versions": PROMPT_VERSIONS,
        "prompt_sha256": prompt_hashes,
    }
    (args.output / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
