from __future__ import annotations

import re
from collections import defaultdict
from typing import Any


# Canonical identity -> display name and taxonomy category.
TECHNOLOGY_CATALOG = {
    "apache-http-server": ("Apache HTTP Server", "web_server"),
    "nginx": ("Nginx", "web_server"),
    "openresty": ("OpenResty", "web_server"),
    "caddy": ("Caddy", "web_server"),
    "cloudflare": ("Cloudflare", "cdn"),
    "imperva": ("Imperva", "waf"),
    "squid": ("Squid", "proxy_server"),
    "openssh": ("OpenSSH", "remote_access_software"),
    "http-3": ("HTTP/3", "network_protocol"),
    "hsts": ("HSTS", "http_security_policy"),
    "basic-authentication": ("Basic Authentication", "http_authentication_scheme"),
    "digest-authentication": ("Digest Authentication", "http_authentication_scheme"),
    "jquery": ("jQuery", "javascript_library"),
    "slick": ("Slick", "javascript_library"),
    "spring-framework": ("Spring Framework", "application_framework"),
    "java": ("Java", "programming_language"),
    "go": ("Go", "programming_language"),
    "java-runtime-environment": ("Java Runtime Environment", "runtime_environment"),
}

ALIASES = {
    "apache": "apache-http-server",
    "apache http server": "apache-http-server",
    "http server": None,  # Generic product name; resolve only with a known CPE vendor.
    "openresty": "openresty",
    "cloudflare": "cloudflare",
    "incapsula": "imperva",
    "imperva": "imperva",
    "openssh": "openssh",
    "http/3": "http-3",
    "hsts": "hsts",
    "basic": "basic-authentication",
    "basic authentication": "basic-authentication",
    "digest": "digest-authentication",
    "digest authentication": "digest-authentication",
    "jquery": "jquery",
    "slick": "slick",
    "spring": "spring-framework",
    "spring framework": "spring-framework",
    "spring_framework": "spring-framework",
    "java": "java",
    "jre": "java-runtime-environment",
    "java runtime environment": "java-runtime-environment",
    "golang": "go",
    "go": "go",
    "caddy": "caddy",
    "nginx": "nginx",
    "squid": "squid",
}

COMPONENT_CATEGORY_MAP = {
    "programming languages": "programming_language",
    "web servers": "web_server",
    "reverse proxies": "reverse_proxy",
    "web frameworks": "application_framework",
    "frameworks": "application_framework",
    "javascript libraries": "javascript_library",
    "databases": "database",
    "content management systems": "cms",
    "operating systems": "operating_system",
    "cdn": "cdn",
    "cloud": "cloud_platform",
}

DETECTION_CONFIDENCE = {
    "http_server_header": 0.95,
    "product_banner": 0.95,
    "http_component": 0.90,
    "cpe": 0.90,
}

# CPE vendor/product pairs are important: e.g. apache:http_server is
# Apache HTTP Server, while a bare "http_server" is not a useful identity.
CPE_VENDOR_PRODUCT_MAP = {
    ("apache", "http_server"): "apache-http-server",
    ("f5", "nginx"): "nginx",
    ("imperva", "incapsula"): "imperva",
    ("openbsd", "openssh"): "openssh",
    ("oracle", "jre"): "java-runtime-environment",
    ("vmware", "spring_framework"): "spring-framework",
    ("jquery", "jquery"): "jquery",
    ("squid-cache", "squid"): "squid",
    ("golang", "go"): "go",
    ("caddyserver", "caddy"): "caddy",
    ("cloudflare", "cloudflare"): "cloudflare",
}


def _clean(value: str) -> str:
    return re.sub(r"\s+", " ", value.strip().lower())


def _key(value: str) -> str | None:
    cleaned = _clean(value)
    alias = ALIASES.get(cleaned, cleaned)
    if alias is None:
        return None
    return re.sub(r"[\s_]+", "-", alias)


def _parse_server_header(value: str) -> tuple[str, str | None]:
    value = value.strip()
    # Preserve the version separately: "openresty/1.31.1.1", "squid/5.5".
    match = re.match(r"^([^/\s]+)(?:/([^\s]+))?", value)
    if match:
        return match.group(1), match.group(2)
    return value, None


def _parse_cpe(cpe: str) -> tuple[str | None, str | None, str | None]:
    parts = cpe.split(":")
    if len(parts) >= 6 and parts[0:2] == ["cpe", "2.3"]:
        vendor, product, version = parts[3], parts[4], parts[5]
    elif len(parts) >= 4 and parts[0] == "cpe" and parts[1].startswith("/"):
        vendor, product = parts[2], parts[3]
        version = parts[4] if len(parts) > 4 else None
    else:
        return None, None, None

    if not product or product in {"*", "-"}:
        return None, None, None
    if version in {"*", "-", ""}:
        version = None
    return vendor.lower(), product.lower(), version


def _identity(name: str, *, vendor: str | None = None,
              product: str | None = None) -> tuple[str | None, str, str]:
    if vendor and product:
        mapped = CPE_VENDOR_PRODUCT_MAP.get((vendor.lower(), product.lower()))
        if mapped:
            display, category = TECHNOLOGY_CATALOG[mapped]
            return mapped, display, category

    key = _key(name)
    if key and key in TECHNOLOGY_CATALOG:
        display, category = TECHNOLOGY_CATALOG[key]
        return key, display, category

    # Do not turn generic CPE labels into fake technology identities.
    if _clean(name) in {"http server", "server"}:
        return None, "", "unknown"

    # Retain unfamiliar server-header/component identities, but do not
    # pretend they are a known product category.
    display = name.strip()
    fallback = re.sub(r"[\s_]+", "-", _clean(display))
    return fallback, display, "unknown"


def extract_technologies(observation: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract canonical technologies with supporting detection methods."""

    detected: dict[str, dict[str, Any]] = defaultdict(lambda: {
        "technology": None,
        "normalized_name": None,
        "category": "unknown",
        "detection_methods": set(),
        "detected_values": set(),
        "versions": set(),
    })

    def add(name: str, method: str, *, category_hint: str | None = None,
            version: str | None = None, vendor: str | None = None,
            product: str | None = None) -> None:
        key, display, category = _identity(
            name, vendor=vendor, product=product
        )
        if not key:
            return

        item = detected[key]
        item["technology"] = display
        item["normalized_name"] = key

        if category != "unknown":
            item["category"] = category
        elif category_hint and item["category"] == "unknown":
            item["category"] = category_hint

        item["detection_methods"].add(method)
        item["detected_values"].add(name.strip())
        if version:
            item["versions"].add(version.strip())

    http = observation.get("http") or {}
    service = observation.get("service") or {}

    # HTTP Server header. A CDN/edge header is not classified as a web server.
    server = http.get("server")
    if isinstance(server, str) and server.strip():
        server_name, server_version = _parse_server_header(server)
        server_key = _key(server_name)
        if server_key and server_key in TECHNOLOGY_CATALOG:
            _, server_category = TECHNOLOGY_CATALOG[server_key]
        else:
            server_category = "http_server_software"
        add(
            server_name,
            "http_server_header",
            category_hint=server_category,
            version=server_version,
        )

    # Shodan components. Explicit technology identities override broad labels
    # such as "Security" or "Miscellaneous".
    components = http.get("components") or {}
    if isinstance(components, dict):
        for name, metadata in components.items():
            if not isinstance(name, str) or not name.strip():
                continue
            metadata = metadata if isinstance(metadata, dict) else {}
            category_hint = None
            for category in metadata.get("categories") or []:
                category_hint = COMPONENT_CATEGORY_MAP.get(
                    _clean(str(category))
                )
                if category_hint:
                    break
            add(name, "http_component", category_hint=category_hint)

    # CPE vendor + product + version gives a more precise identity than
    # extracting the product token alone.
    for cpe in service.get("cpe") or []:
        if not isinstance(cpe, str):
            continue
        vendor, product, version = _parse_cpe(cpe)
        if not vendor or not product:
            continue

        mapped = CPE_VENDOR_PRODUCT_MAP.get((vendor, product))
        if mapped:
            display, category = TECHNOLOGY_CATALOG[mapped]
            add(
                display,
                "cpe",
                category_hint=category,
                version=version,
                vendor=vendor,
                product=product,
            )
            continue

        # Generic CPE product tokens such as http_server are deliberately
        # ignored unless the vendor/product pair is recognised above.
        if product in {"http_server", "server"}:
            continue

        add(
            product.replace("_", " "),
            "cpe",
            version=version,
            vendor=vendor,
            product=product,
        )

    results = []
    for item in detected.values():
        methods = sorted(item["detection_methods"])
        versions = sorted(item["versions"])
        item["detection_methods"] = methods
        item["detected_values"] = sorted(item["detected_values"])
        item["versions"] = versions
        item["version"] = versions[0] if len(versions) == 1 else None
        item["confidence"] = max(
            DETECTION_CONFIDENCE.get(method, 0.5) for method in methods
        )
        results.append(item)

    return sorted(results, key=lambda item: item["normalized_name"])
