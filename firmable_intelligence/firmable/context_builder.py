
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import Any

from .analyzers import analyze_account


def _safe_dict(value: Any) -> dict:
    """Return a dictionary or an empty dictionary for nullable fields."""
    return value if isinstance(value, dict) else {}


def _safe_list(value: Any) -> list:
    """Return a list or an empty list for nullable fields."""
    return value if isinstance(value, list) else []


def _counter_dict(counter: Counter) -> dict:
    """Convert Counter keys to strings for BSON compatibility."""
    return {str(key): count for key, count in counter.items()}


def _build_infrastructure(
    account: dict,
    observations: list[dict],
) -> dict:
    """Build an infrastructure fingerprint from persisted observations."""

    ports = Counter()
    products = Counter()
    countries = Counter()
    providers = Counter()
    isps = Counter()
    asns = Counter()
    services = Counter()
    web_servers = Counter()
    http_status_codes = Counter()
    technologies = Counter()
    cpe_inventory = Counter()

    for obs in observations:
        asset = _safe_dict(obs.get("asset"))
        service = _safe_dict(obs.get("service"))
        network = _safe_dict(obs.get("network"))
        location = _safe_dict(network.get("location"))
        http = _safe_dict(obs.get("http"))

        # Network ports
        port = asset.get("port")
        if port is not None:
            ports[port] += 1

        # Detected products
        product = service.get("product")
        if product:
            products[product] += 1

        # Hosting/network organisation
        org = network.get("org")
        if org:
            providers[org] += 1

        isp = network.get("isp")
        if isp:
            isps[isp] += 1

        asn = network.get("asn")
        if asn:
            asns[asn] += 1

        # Geographic observations
        country = location.get("country_name")
        if country:
            countries[country] += 1

        # Shodan service/module
        module = service.get("shodan_module")
        if module:
            services[module] += 1

        # HTTP server and response
        server = http.get("server")
        if server:
            web_servers[server] += 1

        status = http.get("status")
        if status is not None:
            http_status_codes[str(status)] += 1

        # HTTP technology fingerprints
        components = _safe_dict(http.get("components"))
        for technology in components:
            technologies[technology] += 1

        # CPE inventory
        for cpe in _safe_list(service.get("cpe")):
            if cpe:
                cpe_inventory[cpe] += 1

    return {
        "unique_assets": len(account.get("asset_ids", [])),
        "observations": len(observations),

        "ports_observed": sorted(ports),
        "port_observation_counts": _counter_dict(ports),

        "products_detected": _counter_dict(products),
        "network_orgs_observed": _counter_dict(providers),

        "services": _counter_dict(services),
        "technologies_detected": _counter_dict(technologies),
        "web_servers": _counter_dict(web_servers),
        "http_status_codes": _counter_dict(http_status_codes),
        "cpe_inventory": _counter_dict(cpe_inventory),

        "isps_observed": _counter_dict(isps),
        "asns_observed": _counter_dict(asns),
        "observed_countries": _counter_dict(countries),

        "asset_ids": sorted(account.get("asset_ids", [])),
    }


def _build_security_posture(findings: list[dict]) -> dict:
    """Summarise existing analyzer findings without generating new ones."""

    findings_by_type = Counter(
        f.get("type", "unknown")
        for f in findings
    )

    findings_by_severity = Counter(
        f.get("severity", "unknown")
        for f in findings
    )

    return {
        "insight_count": len(findings),

        "critical_cve_associations": sum(
            1 for f in findings
            if f.get("type") == "cve_association"
            and f.get("severity") == "critical"
        ),

        "high_cve_associations": sum(
            1 for f in findings
            if f.get("type") == "cve_association"
            and f.get("severity") == "high"
        ),

        "potential_database_exposures": sum(
            1 for f in findings
            if f.get("type") == "potential_exposed_database"
        ),

        "remote_access_observations": sum(
            1 for f in findings
            if f.get("type") == "internet_facing_remote_access"
        ),

        "findings_by_type": _counter_dict(findings_by_type),
        "findings_by_severity": _counter_dict(findings_by_severity),

        "assessment_status": (
            "findings_detected" if findings else "no_findings_detected"
        ),
    }


def _build_data_quality(
    observations: list[dict],
    findings: list[dict],
) -> dict:
    """Calculate observation coverage and temporal metadata."""

    timestamps = [
        obs.get("observed_at")
        for obs in observations
        if obs.get("observed_at")
    ]

    sources = sorted({
        obs.get("source")
        for obs in observations
        if obs.get("source")
    })

    unique_domains = {
        domain
        for obs in observations
        for domain in (
            _safe_dict(obs.get("asset")).get("all_domains")
            or _safe_dict(obs.get("asset")).get("domains")
            or []
        )
        if domain
    }

    unique_services = {
        _safe_dict(obs.get("service")).get("shodan_module")
        for obs in observations
        if _safe_dict(obs.get("service")).get("shodan_module")
    }

    return {
        "observation_count": len(observations),
        "evidence_count": len(findings),
        "unique_domains": len(unique_domains),
        "unique_services": len(unique_services),
        "data_sources": sources or ["shodan"],

        "first_observed": min(timestamps) if timestamps else None,
        "last_observed": max(timestamps) if timestamps else None,

        "source": "shodan",

        "confidence_note": (
            "Account-to-domain association only; provider attribution "
            "and business ownership need enrichment."
        ),
    }


def build_account_contexts(
    resolution: dict,
) -> tuple[list[dict], list[dict]]:
    """
    Build account contexts and findings from an in-memory entity resolution.

    Used by the legacy JSON-output pipeline.
    """

    contexts = []
    all_insights = []

    account_observations = resolution.pop(
        "_account_observations", {}
    )

    all_source_observations = resolution.pop(
        "_all_observations", []
    )

    assigned_observation_ids = set()

    for account in resolution.get("accounts", []):
        account_id = account["account_id"]

        observations = account_observations.get(
            account_id, []
        )

        assigned_observation_ids.update(
            obs["observation_id"]
            for obs in observations
        )

        findings = analyze_account(
            account_id,
            observations
        )

        all_insights.extend(findings)

        timestamps = [
            obs.get("observed_at")
            for obs in observations
            if obs.get("observed_at")
        ]

        context = {
            "account_id": account_id,
            "context_version": 1,
            "generated_at": datetime.now(
                timezone.utc
            ).isoformat(),

            "identity": {
                "primary_domain": account["primary_domain"],
                "domains": account.get("domains", []),
                "company_name": None,
                "industry": None,
                "employee_range": None,
                "identity_confidence": account.get(
                    "identity_confidence",
                    "domain_association_only"
                ),
                "note": (
                    "Domain association is inferred from Shodan data; "
                    "legal business ownership is not independently verified."
                ),
            },

            "infrastructure": _build_infrastructure(
                account,
                observations
            ),

            "security_posture": _build_security_posture(
                findings
            ),

            "data_quality": _build_data_quality(
                observations,
                findings
            ),

            "insight_ids": [
                finding["insight_id"]
                for finding in findings
            ],
        }

        contexts.append(context)

    # Generate asset-level findings for observations
    # that cannot safely be attributed to an account.

    all_observations = {
        obs["observation_id"]: obs
        for obs in all_source_observations
    }

    for obs_id in assigned_observation_ids:
        all_observations.pop(obs_id, None)

    for obs in all_observations.values():
        all_insights.extend(
            analyze_account(None, [obs])
        )

    return contexts, all_insights


def build_single_account_context(
    account: dict,
    observations: list[dict],
    findings: list[dict],
) -> dict:
    """
    Build one account context from all persisted observations
    and persisted insights.

    Used by the MongoDB incremental ingestion pipeline.
    """

    timestamps = [
        obs.get("observed_at")
        for obs in observations
        if obs.get("observed_at")
    ]

    return {
        "account_id": account["account_id"],

        "identity": {
            "primary_domain": account["primary_domain"],
            "domains": sorted(account.get("domains", [])),
            "company_name": account.get("company_name"),
            "industry": account.get("industry"),
            "employee_range": account.get("employee_range"),

            "identity_confidence": account.get(
                "identity_confidence",
                "domain_association_only"
            ),

            "note": (
                "Domain association is inferred from source observations; "
                "legal business ownership is not independently verified."
            ),
        },

        "infrastructure": _build_infrastructure(
            account,
            observations
        ),

        "security_posture": _build_security_posture(
            findings
        ),

        "data_quality": _build_data_quality(
            observations,
            findings
        ),

        "insight_ids": sorted(
            finding["insight_id"]
            for finding in findings
        ),
    }
