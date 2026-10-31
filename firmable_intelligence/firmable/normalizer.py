from __future__ import annotations
import hashlib, ipaddress, json
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any


def json_safe(value: Any):
    if isinstance(value, Decimal): return float(value)
    if isinstance(value, dict): return {str(k): json_safe(v) for k, v in value.items()}
    if isinstance(value, list): return [json_safe(v) for v in value]
    return value


def normalise_domain(value: str | None) -> str | None:
    if not value or not isinstance(value, str): return None
    value = value.strip().lower().rstrip(".")
    if not value or " " in value: return None
    # Ignore IP literals supplied in hostname/domain fields.
    try:
        ipaddress.ip_address(value.strip("[]")); return None
    except ValueError:
        pass
    return value if "." in value else None


def ip_from_record(record: dict) -> str | None:
    candidate = record.get("ip_str") or record.get("ipv6")
    if candidate:
        try: return str(ipaddress.ip_address(candidate))
        except ValueError: pass
    numeric = record.get("ip")
    if isinstance(numeric, int):
        try: return str(ipaddress.ip_address(numeric))
        except ValueError: pass
    return None


def normalise_record(record: dict, source: str = "shodan") -> dict:
    ip = ip_from_record(record)
    hosts = sorted({d for x in (record.get("hostnames") or []) if (d := normalise_domain(x))})
    domains = sorted({d for x in (record.get("domains") or []) if (d := normalise_domain(x))})
    all_domains = sorted(set(hosts + domains))
    timestamp = record.get("timestamp")
    try:
        observed_at = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00")).isoformat()
    except (ValueError, TypeError):
        observed_at = None
    raw = json.dumps(json_safe(record), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    observation_id = hashlib.sha256((source + "|" + raw).encode()).hexdigest()[:24]
    http = record.get("http") or {}
    ssl = record.get("ssl") or {}
    ssh = record.get("ssh") or {}
    opts = record.get("opts") or {}
    vulns = opts.get("vulns") or {}
    return {
        "observation_id": observation_id,
        "source": source,
        "observed_at": observed_at,
        "asset": {"ip": ip, "port": record.get("port"), "transport": record.get("transport"),
                  "hostnames": hosts, "domains": domains, "all_domains": all_domains},
        "network": {"org": record.get("org"), "isp": record.get("isp"), "asn": record.get("asn"),
                    "location": json_safe(record.get("location") or {}), "cloud": json_safe(record.get("cloud") or {})},
        "service": {"product": record.get("product"), "version": record.get("version"),
                    "os": record.get("os"), "cpe": record.get("cpe") or [], "cpe23": record.get("cpe23") or [],
                    "tags": record.get("tags") or [], "shodan_module": (record.get("_shodan") or {}).get("module")},
        "http": {"status": http.get("status"), "server": http.get("server"), "waf": http.get("waf"),
                 "title": http.get("title"), "headers": json_safe(http.get("headers") or {}),
                 "components": json_safe(http.get("components") or {})} if http else None,
        "ssl": {"versions": ssl.get("versions") or [], "ciphers": json_safe(ssl.get("ciphers") or []),
                "cert": json_safe(ssl.get("cert") or {}), "jarm": ssl.get("jarm")} if ssl else None,
        "ssh": {"kex": json_safe(ssh.get("kex") or {}), "mac": ssh.get("mac"),
                "cipher": ssh.get("cipher"), "type": ssh.get("type")} if ssh else None,
        "vulnerabilities": json_safe(vulns),
        "raw": json_safe(record),
    }
