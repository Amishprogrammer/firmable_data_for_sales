import hashlib
import json
import re

def stable_id(prefix, value):
    digest = hashlib.sha1(value.encode("utf-8")).hexdigest()[:12]
    return f"{prefix}_{digest}"

def compact_record(record, index):
    ip = (
        record.get("ip_str")
        or record.get("ip")
        or record.get("ipv6")
        or "unknown"
    )
    port = record.get("port")
    transport = record.get("transport") or "unknown"
    module = record.get("_shodan", {}).get("module") or record.get("module") or "unknown"
    service = record.get("product") or record.get("data") or ""
    if isinstance(service, str):
        service = re.sub(r"\s+", " ", service).strip()[:1200]

    evidence_id = stable_id("ev", f"{index}|{ip}|{port}|{module}")
    shodan = record.get("_shodan") or {}
    opts = record.get("opts") or {}
    http = record.get("http") or {}
    ssl = record.get("ssl") or {}

    return {
        "evidence_id": evidence_id,
        "asset": {
            "ip": ip,
            "port": port,
            "transport": transport,
            "org": record.get("org"),
            "isp": record.get("isp"),
            "asn": record.get("asn"),
            "hostnames": (record.get("hostnames") or [])[:10],
            "domains": (record.get("domains") or [])[:10],
        },
        "service": {
            "module": module,
            "product": record.get("product"),
            "version": record.get("version"),
            "data_excerpt": service,
            "cpe": (record.get("cpe") or [])[:10],
            "cpe23": (record.get("cpe23") or [])[:10],
            "tags": (record.get("tags") or [])[:20],
            "os": record.get("os"),
        },
        "protocol_evidence": {
            "has_banner": bool(record.get("data")),
            "http_status": http.get("status"),
            "http_server": http.get("server"),
            "http_title": http.get("title"),
            "http_components": list((http.get("components") or {}).keys())[:30],
            "ssl_versions": (ssl.get("versions") or [])[:20],
            "shodan_module": module,
        },
        "source": {
            "timestamp": shodan.get("crawler") or record.get("timestamp"),
            "source_name": "Shodan",
        },
    }

def load_records(path):
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict):
        for key in ("matches", "data", "results", "records"):
            if isinstance(data.get(key), list):
                return data[key]
        raise ValueError("JSON object does not contain a recognised records array.")
    if not isinstance(data, list):
        raise ValueError("Expected a JSON array of Shodan records.")
    return data
