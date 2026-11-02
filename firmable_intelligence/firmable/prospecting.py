from __future__ import annotations

from typing import Any


def _clamp(value: float, low: float = 0, high: float = 100) -> int:
    return int(max(low, min(high, round(value))))


def build_prospect_row(account: dict, context: dict | None, insight_count: int, technology_count: int) -> dict[str, Any]:
    """Return separate, explainable infrastructure and evidence-backed risk scores."""
    context = context or {}
    infrastructure = context.get("infrastructure") or {}
    security = context.get("security_posture") or {}
    data_quality = context.get("data_quality") or {}

    asset_count = int(infrastructure.get("unique_assets") or len(account.get("asset_ids") or []))
    domain_count = len(account.get("domains") or [])

    asset_points = min(asset_count, 20) * 2.0
    domain_points = min(domain_count, 5) * 3.0
    technology_points = min(technology_count, 20) * 0.75
    infrastructure_score = _clamp(asset_points + domain_points + technology_points)

    severity_counts = security.get("findings_by_severity") or {}
    # Findings are weighted by recorded severity; no finding means zero observed risk,
    # not a claim that the account is secure.
    severity_weights = {
        "informational": 1,
        "low": 5,
        "medium": 12,
        "high": 25,
        "critical": 40,
    }
    risk_contributions = {
        severity: int(count or 0) * weight
        for severity, weight in severity_weights.items()
        for count in [severity_counts.get(severity, 0)]
    }
    risk_score = _clamp(sum(risk_contributions.values()))
    rated_finding_count = sum(int(severity_counts.get(key, 0) or 0) for key in severity_weights)
    if insight_count and rated_finding_count == 0:
        priority = "UNRATED"
    else:
        priority = "P1" if risk_score >= 70 else "P2" if risk_score >= 45 else "P3" if risk_score >= 20 else "P4"

    products = []
    if asset_count or domain_count:
        products.append({
            "name": "EASM",
            "reason": "Attributable external assets/domains are present",
            "basis": "infrastructure_footprint",
        })
    if insight_count:
        products.append({
            "name": "Vulnerability Management",
            "reason": "Stored security analyzer findings are present",
            "basis": "security_findings",
        })

    return {
        "account_id": account.get("account_id"),
        "domain": account.get("primary_domain"),
        "domains": sorted(account.get("domains") or []),
        "identity_confidence": account.get("identity_confidence", "domain_association_only"),
        "asset_count": asset_count,
        "insight_count": insight_count,
        "technology_count": technology_count,
        "signal_score": infrastructure_score,
        "infrastructure_score": infrastructure_score,
        "infrastructure_score_breakdown": {
            "assets": {"count": asset_count, "weight": 2.0, "cap": 20, "points": asset_points,
                       "reason": f"{asset_count} attributable assets observed; maximum contribution is 40"},
            "domains": {"count": domain_count, "weight": 3.0, "cap": 5, "points": domain_points,
                        "reason": f"{domain_count} associated domains observed; maximum contribution is 15"},
            "technologies": {"count": technology_count, "weight": 0.75, "cap": 20, "points": technology_points,
                             "reason": f"{technology_count} technology fingerprints observed; maximum contribution is 15"},
            "total": infrastructure_score,
            "meaning": "Infrastructure footprint only; it is not a security risk or purchase-probability score.",
        },
        "security_risk_score": risk_score,
        "security_risk_breakdown": {
            "finding_count": insight_count,
            "severity_counts": severity_counts,
            "severity_weights": severity_weights,
            "contributions": risk_contributions,
            "total": risk_score,
            "assessment_status": security.get("assessment_status") or ("findings_detected" if insight_count else "no_findings_detected"),
            "unrated_findings": max(0, insight_count - rated_finding_count),
            "reason": "Weighted from stored security findings by severity. Findings without a recognized severity are excluded and marked unrated. No stored findings produce a score of zero, not a guarantee of security.",
        },
        "priority": priority,
        "recommended_products": products,
        "last_observed": data_quality.get("last_observed"),
        "score_label": "Infrastructure footprint score — not purchase probability; separate from security risk",
        "priority_label": "Security priority derived from recorded finding severity",
    }
