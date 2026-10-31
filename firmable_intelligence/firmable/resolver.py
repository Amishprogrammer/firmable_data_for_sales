from __future__ import annotations
import hashlib
from collections import defaultdict

# Infrastructure/provider-controlled suffixes are not treated as customer accounts.
NON_CUSTOMER_SUFFIXES = {
    "googleusercontent.com", "incapdns.net", "cloudfront.net", "cloudflare.com",
    "amazonaws.com", "azurewebsites.net", "azure.com", "akamaiedge.net",
    "akamai.net", "fastly.net", "wordpress.com", "wixsite.com", "blogspot.com",
    "serverhub.com", "siteserverconfig.com", "btcentralplus.com", "prod-infinitum.com.mx",
    "your-server.de", "inmotionhosting.com", "goodsrv.de", "spectrum.com",
    "telecomitalia.it", "connetta.it", "in-addr.arpa"
}


def registrable_domain(domain: str) -> str:
    """Conservative fallback. Install tldextract for public-suffix-list accuracy."""
    try:
        import tldextract  # type: ignore
        ext = tldextract.extract(domain)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}"
    except ImportError:
        pass
    parts = domain.split(".")
    # Basic support for common two-label public suffixes; not a full PSL implementation.
    two_label_suffixes = {"co.uk", "org.uk", "com.au", "co.in", "com.sg", "co.jp", "com.br"}
    suffix2 = ".".join(parts[-2:]) if len(parts) >= 2 else domain
    if suffix2 in two_label_suffixes and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain


def is_provider_domain(domain: str) -> bool:
    # A bare public suffix (e.g. com.mx) is not a registrable business domain.
    public_suffixes = {"com.mx", "co.uk", "org.uk", "com.au", "co.in", "com.sg", "co.jp", "com.br", "in-addr.arpa"}
    if domain in public_suffixes:
        return True
    return any(domain == suffix or domain.endswith("." + suffix) for suffix in NON_CUSTOMER_SUFFIXES)


def _id(prefix: str, value: str) -> str:
    return prefix + "_" + hashlib.sha1(value.encode()).hexdigest()[:12]


def resolve_entities(observations: list[dict]) -> dict:
    assets, domains, accounts = {}, {}, {}
    relationships = []
    account_observations = defaultdict(list)
    unresolved = []

    for obs in observations:
        a = obs["asset"]
        ip = a.get("ip")
        asset_id = _id("asset", ip) if ip else _id("assetobs", obs["observation_id"])
        if asset_id not in assets:
            assets[asset_id] = {"asset_id": asset_id, "ip": ip, "observation_ids": [], "ports": [],
                                "domains": [], "products": [], "providers": [], "asns": [], "first_seen": None, "last_seen": None}
        asset = assets[asset_id]
        asset["observation_ids"].append(obs["observation_id"])
        if a.get("port") is not None and a["port"] not in asset["ports"]: asset["ports"].append(a["port"])
        ts = obs.get("observed_at")
        if ts:
            asset["first_seen"] = min(filter(None, [asset["first_seen"], ts]), default=ts)
            asset["last_seen"] = max(filter(None, [asset["last_seen"], ts]), default=ts)
        for field in ("product",):
            value = obs["service"].get(field)
            if value and value not in asset["products"]: asset["products"].append(value)
        for value in (obs["network"].get("org"), obs["network"].get("isp")):
            if value and value not in asset["providers"]: asset["providers"].append(value)
        asn = obs["network"].get("asn")
        if asn and asn not in asset["asns"]: asset["asns"].append(asn)
        relationships.append({"from_type": "asset", "from_id": asset_id, "relationship": "observed_in", "to_type": "observation", "to_id": obs["observation_id"], "confidence": 1.0, "basis": "same Shodan observation"})

        customer_domains = [d for d in a.get("all_domains", []) if not is_provider_domain(d)]
        account_keys = set()
        for domain in a.get("all_domains", []):
            domain_id = _id("domain", domain)
            domains.setdefault(domain_id, {"domain_id": domain_id, "domain": domain, "is_provider_domain": is_provider_domain(domain), "observation_ids": [], "asset_ids": []})
            if obs["observation_id"] not in domains[domain_id]["observation_ids"]:
                domains[domain_id]["observation_ids"].append(obs["observation_id"])
            if asset_id not in domains[domain_id]["asset_ids"]: domains[domain_id]["asset_ids"].append(asset_id)
            if domain not in asset["domains"]: asset["domains"].append(domain)
            relationships.append({"from_type": "domain", "from_id": domain_id, "relationship": "observed_on", "to_type": "asset", "to_id": asset_id, "confidence": 0.85, "basis": "hostname/domain reported by Shodan; not proof of ownership"})
        for domain in customer_domains:
            account_keys.add(registrable_domain(domain))
        if len(account_keys) > 1:
            # Preserve ambiguity rather than merging unrelated registrable domains.
            unresolved.append({"observation_id": obs["observation_id"], "asset_id": asset_id, "reason": "multiple unrelated customer domains in one observation", "candidate_domains": sorted(account_keys)})
            continue
        if account_keys:
            account_domain = next(iter(account_keys))
            account_id = _id("account", account_domain)
            accounts.setdefault(account_id, {"account_id": account_id, "primary_domain": account_domain, "domains": [], "asset_ids": [], "observation_ids": [], "identity_confidence": "domain_association_only"})
            acct = accounts[account_id]
            for d in customer_domains:
                if d not in acct["domains"]: acct["domains"].append(d)
            if asset_id not in acct["asset_ids"]: acct["asset_ids"].append(asset_id)
            if obs["observation_id"] not in acct["observation_ids"]: acct["observation_ids"].append(obs["observation_id"])
            account_observations[account_id].append(obs)
            relationships.append({"from_type": "account", "from_id": account_id, "relationship": "associated_with", "to_type": "domain", "to_id": _id("domain", account_domain), "confidence": 0.65, "basis": "registrable domain inferred from Shodan hostname/domain; company ownership not independently verified"})
        else:
            unresolved.append({"observation_id": obs["observation_id"], "asset_id": asset_id, "reason": "no customer domain suitable for account resolution", "candidate_domains": a.get("all_domains", [])})

    for asset in assets.values():
        asset["ports"].sort(); asset["domains"].sort(); asset["products"].sort()
    return {"assets": list(assets.values()), "domains": list(domains.values()), "accounts": list(accounts.values()),
            "relationships": relationships, "unresolved": unresolved,
            "_account_observations": {k: v for k, v in account_observations.items()},
            "_all_observations": observations}
