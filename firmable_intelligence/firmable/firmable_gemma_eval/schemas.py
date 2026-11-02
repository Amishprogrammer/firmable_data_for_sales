import json
import re

def extract_json(text):
    text = (text or "").strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    # Recover a JSON object/array if the model wrapped it in prose or fences.
    for opener, closer in (("{", "}"), ("[", "]")):
        start = text.find(opener)
        end = text.rfind(closer)
        if start >= 0 and end > start:
            try:
                return json.loads(text[start:end + 1])
            except json.JSONDecodeError:
                continue
    raise ValueError("Model response did not contain valid JSON.")

def as_candidate_list(value, key="candidates"):
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        candidates = value.get(key)
        if isinstance(candidates, list):
            return candidates
        # Some models return the candidate fields directly for a single result.
        if "candidate_id" in value:
            return [value]
    raise ValueError(f"Expected a JSON object with a '{key}' array.")

def basic_candidate_checks(candidate, allowed_evidence_ids):
    errors = []
    if not isinstance(candidate, dict):
        return ["candidate is not an object"]
    if not candidate.get("candidate_id"):
        errors.append("missing candidate_id")
    evidence_ids = candidate.get("evidence_ids", [])
    if not isinstance(evidence_ids, list):
        errors.append("evidence_ids must be an array")
    else:
        for evidence_id in evidence_ids:
            if evidence_id not in allowed_evidence_ids:
                errors.append(f"unknown evidence_id: {evidence_id}")

    confidence = candidate.get("confidence")
    if confidence is not None:
        try:
            if not 0 <= float(confidence) <= 1:
                errors.append("confidence must be between 0 and 1")
        except (TypeError, ValueError):
            errors.append("confidence must be numeric")

    return errors

def deterministic_insight_checks(candidate, evidence, allowed_evidence_ids):
    errors = basic_candidate_checks(candidate, allowed_evidence_ids)
    text = " ".join(str(candidate.get(k, "")) for k in
                    ("title", "description", "reasoning", "category")).lower()
    all_tags = {str(t).lower() for item in evidence for t in item["service"].get("tags", [])}
    has_vuln_evidence = any(
        item["service"].get("cve") or item["service"].get("vulns")
        for item in evidence
    )
    if re.search(r"\b(cve-\d{4}-\d+|exploitable|actively exploited|remote code execution)\b", text):
        if not has_vuln_evidence:
            errors.append("vulnerability/exploit claim lacks CVE or vulnerability evidence")
    if re.search(r"\b(headquarters|head office|based in|located in)\b", text):
        errors.append("possible headquarters/location inference; validate against explicit account evidence")
    if re.search(r"\b(owns|owned by|customer of|belongs to)\b", text):
        if any(item["asset"].get("org") for item in evidence):
            errors.append("ownership wording may confuse network provider with customer ownership")
    if re.search(r"\b(migrated|newly appeared|disappeared|increased|decreased|changed|remediated)\b", text):
        errors.append("temporal-change claim requires comparable historical observations")
    if any(t in all_tags for t in ("cdn", "cloud")) and re.search(r"\b(company|customer|account)\b", text):
        errors.append("provider/CDN attribution requires explicit customer ownership evidence")
    return sorted(set(errors))
