from __future__ import annotations
from datetime import datetime, timezone
from typing import Any

DB_PORTS = {1433: "Microsoft SQL Server", 1521: "Oracle Database", 3306: "MySQL", 5432: "PostgreSQL", 27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch", 5984: "CouchDB"}
REMOTE_PORTS = {22: "SSH", 3389: "RDP", 5900: "VNC", 5985: "WinRM", 5986: "WinRM over TLS"}
LEGACY_TLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}


def _insight(account_id: str | None, obs: dict, kind: str, severity: str, title: str, description: str,
             confidence: float, status: str = "potential", extra: dict | None = None) -> dict:
    result = {"insight_id": f"{account_id or 'unassigned'}:{obs['observation_id']}:{kind}", "account_id": account_id,
              "asset_ip": obs["asset"].get("ip"), "observation_id": obs["observation_id"],
              "type": kind, "severity": severity, "title": title, "description": description,
              "confidence": confidence, "status": status, "observed_at": obs.get("observed_at"),
              "analyzer": "rules_v1", "evidence": {"port": obs["asset"].get("port"), "product": obs["service"].get("product"), "version": obs["service"].get("version")}}
    if extra: result["evidence"].update(extra)
    return result


def analyze_account(account_id: str | None, observations: list[dict]) -> list[dict]:
    findings = []
    for obs in observations:
        port = obs["asset"].get("port")
        product = (obs["service"].get("product") or "").lower()
        # Port-only matches are explicitly labelled potential; service detection is not assumed.
        if port in DB_PORTS:
            findings.append(_insight(account_id, obs, "potential_exposed_database", "high",
                f"Potential {DB_PORTS[port]} exposure", f"A public-facing observation was recorded on port {port}, commonly associated with {DB_PORTS[port]}. Confirm the protocol and access controls before treating this as an exposed database.", 0.55,
                extra={"service_hypothesis": DB_PORTS[port], "detection_basis": "port heuristic"}))
        if port in REMOTE_PORTS:
            findings.append(_insight(account_id, obs, "internet_facing_remote_access", "medium",
                f"Internet-facing {REMOTE_PORTS[port]} port observed", f"Shodan observed a public-facing service on port {port}. This is an exposure signal, not proof of a misconfiguration.", 0.75,
                extra={"service_hypothesis": REMOTE_PORTS[port], "detection_basis": "port heuristic"}))
        vulns = obs.get("vulnerabilities") or {}
        if isinstance(vulns, dict): vuln_items = vulns.items()
        elif isinstance(vulns, list): vuln_items = [(str(v.get("id") or v.get("cve") or i), v) for i, v in enumerate(vulns) if isinstance(v, dict)]
        else: vuln_items = []
        for cve, detail in vuln_items:
            detail = detail if isinstance(detail, dict) else {}
            verified = bool(detail.get("verified", False))
            cvss = detail.get("cvss") or detail.get("cvss_v3")
            try: cvss = float(cvss) if cvss is not None else None
            except (TypeError, ValueError): cvss = None
            severity = "critical" if cvss is not None and cvss >= 9 else "high" if cvss is not None and cvss >= 7 else "medium"
            findings.append(_insight(account_id, obs, "cve_association", severity,
                f"CVE association: {cve}", "Shodan associated this observation with a CVE. Validate affected product/version ranges and exploitability before treating it as a confirmed vulnerability.",
                0.95 if verified else 0.55, status="verified" if verified else "potential",
                extra={"cve": cve, "cvss": cvss, "epss": detail.get("epss"), "verified_by_source": verified,
                       "summary": detail.get("summary")}))
        ssl = obs.get("ssl")
        if ssl:
            versions = {str(v).lstrip("+-") for v in ssl.get("versions", []) if str(v).startswith("+")}
            legacy = sorted(versions & LEGACY_TLS)
            cert = ssl.get("cert") or {}
            if legacy:
                findings.append(_insight(account_id, obs, "legacy_tls_protocol", "medium", "Legacy TLS protocol offered",
                    "The TLS scan metadata indicates one or more legacy protocol versions are enabled. Confirm the endpoint configuration and client negotiation.", 0.85,
                    extra={"legacy_versions": legacy}))
            if cert.get("expired") is True:
                findings.append(_insight(account_id, obs, "expired_tls_certificate", "high", "Expired TLS certificate observed",
                    "The source reports the certificate as expired at observation time.", 0.95, status="verified",
                    extra={"certificate_expiry": cert.get("expires"), "subject": cert.get("subject")}))
        ssh = obs.get("ssh")
        if ssh:
            kex = ssh.get("kex") or {}
            algs = set(kex.get("kex_algorithms") or [])
            legacy_algs = sorted(a for a in algs if a.endswith("-sha1") or a == "ssh-rsa")
            if legacy_algs:
                findings.append(_insight(account_id, obs, "legacy_ssh_algorithms_offered", "low", "Legacy SSH algorithms offered",
                    "The SSH handshake metadata lists legacy algorithms among the server's supported options. Their presence does not prove they were negotiated.", 0.8,
                    extra={"algorithms": legacy_algs}))
        http = obs.get("http")
        if http and http.get("status") in (401, 403, 429):
            # Authentication/WAF challenges are observations, not vulnerabilities.
            pass
    return findings
