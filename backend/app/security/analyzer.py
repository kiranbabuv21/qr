import ipaddress
import re
import socket
from urllib.parse import urlparse

from app.ml.features import extract_url_features
from app.ml.model_manager import predict


BRANDS = ("paypal", "google", "microsoft", "apple", "amazon", "bank", "meta")
SUSPICIOUS_TLD = {"zip", "click", "country", "work", "top", "gq", "tk", "ml", "cf", "buzz", "xyz"}


def classify_payload(payload: str) -> str:
    value = payload.strip()
    lower = value.lower()
    if re.match(r"^https?://", lower):
        return "URL"
    if re.match(r"^mailto:", lower) or re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
        return "Email address"
    if re.match(r"^tel:", lower) or re.fullmatch(r"\+?[0-9][0-9 ()-]{5,}", value):
        return "Telephone number"
    if lower.startswith("wifi:"):
        return "Wi-Fi configuration"
    if lower.startswith("begin:vcard"):
        return "Contact card / vCard"
    if lower.startswith("smsto:") or lower.startswith("sms:"):
        return "SMS payload"
    if lower.startswith("upi://") or lower.startswith("bitcoin:") or lower.startswith("ethereum:"):
        return "Payment-related data"
    return "Plain text"


def _registrable_domain(host: str) -> str:
    if not host:
        return ""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        parts = host.rstrip(".").split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _is_private_host(host: str) -> bool:
    try:
        address = ipaddress.ip_address(host)
        return address.is_private or address.is_loopback or address.is_link_local or address.is_reserved
    except ValueError:
        return False


def normalize_url(url: str) -> dict:
    parsed = urlparse(url.strip())
    host = (parsed.hostname or "").lower()
    try:
        port = parsed.port
    except ValueError:
        port = None
    return {
        "scheme": parsed.scheme.lower(),
        "hostname": host,
        "registrable_domain": _registrable_domain(host),
        "path": parsed.path,
        "query": parsed.query,
        "fragment": parsed.fragment,
        "port": port,
        "embedded_credentials": parsed.username is not None or parsed.password is not None,
        "is_ip": bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host)),
    }


def get_domain_intelligence(host: str) -> dict:
    if not host:
        return {"status": "unavailable", "message": "Domain intelligence unavailable.", "dns": "not applicable"}
    if _is_private_host(host):
        return {"status": "blocked", "message": "Private or local destinations are not inspected.", "dns": "blocked"}
    try:
        addresses = sorted({
            item[4][0]
            for item in socket.getaddrinfo(host, None)
            if isinstance(item[4][0], str)
        })
        public_addresses = [address for address in addresses if not _is_private_address(address)]
        if not public_addresses:
            return {"status": "blocked", "message": "Resolved to a private or local network address.", "dns": "blocked"}
        return {"status": "verified", "message": "DNS resolution completed.", "dns": "resolved",
                "address_count": len(public_addresses)}
    except socket.gaierror:
        return {"status": "unavailable", "message": "Domain intelligence unavailable.", "dns": "resolution failed"}


def _is_private_address(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except ValueError:
        return False


def analyze_url(url: str) -> dict:
    parsed = urlparse(url.strip())
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Unsupported URL scheme.")
    normalized = normalize_url(url)
    host = normalized["hostname"]
    if not host:
        raise ValueError("The URL does not contain a valid hostname.")

    features = extract_url_features(url)
    model = predict(url)
    indicators: list[str] = []
    score = 0

    if normalized["scheme"] != "https":
        indicators.append("The destination uses HTTP instead of HTTPS.")
        score += 12
    if normalized["is_ip"]:
        indicators.append("The destination uses an IP address instead of a domain.")
        score += 24
    if normalized["embedded_credentials"]:
        indicators.append("The URL contains embedded username or password information.")
        score += 25
    elif features["at_symbol"]:
        indicators.append("The URL contains an '@' character outside parsed credentials.")
        score += 8
    if features["punycode"] or features["unicode_host"]:
        indicators.append("The hostname uses internationalized or punycode characters.")
        score += 10
    if features["encoded"]:
        indicators.append("The URL contains percent-encoded characters.")
        score += 4
    if features["unusual_port"]:
        indicators.append("The destination uses a non-standard web port.")
        score += 10
    if features["shortener"]:
        indicators.append("The URL uses a known URL-shortening service.")
        score += 12
    if features["suspicious_tld"]:
        indicators.append("The registrable domain uses a suspicious TLD.")
        score += 16
    if features["subdomains"] >= 3:
        indicators.append("The hostname contains an unusually high number of subdomains.")
        score += 14
    if features["special_chars"] >= 8:
        indicators.append("The URL contains an unusually high number of special characters.")
        score += 8
    if features["hyphens"] >= 3:
        indicators.append("The hostname contains multiple hyphens.")
        score += 8
    if features["login_pattern"]:
        indicators.append("The URL contains login or account-verification patterns.")
        score += 10
    if features["redirect_pattern"]:
        indicators.append("The URL contains redirect-related parameters.")
        score += 10
    for brand in BRANDS:
        if brand in host and normalized["registrable_domain"].split(".")[0] not in (brand, f"{brand}-"):
            indicators.append(f"The hostname mentions '{brand}', but the actual domain is {normalized['registrable_domain']}.")
            score += 14
            break

    if _is_private_host(host):
        indicators.append("The destination points to a private or local network.")
        score += 35

    if model["probability"] is not None:
        score += round(model["probability"] * 35)
        indicators.append(
            f"The ML model predicts {model['prediction']} "
            f"with {model['confidence']:.1%} confidence."
        )
    score = max(0, min(100, score))
    if score >= 70:
        risk_level = "HIGH RISK"
        explanation = "Potentially malicious destination detected."
    elif score >= 35:
        risk_level = "CAUTION"
        explanation = "Proceed carefully. Review the destination before opening."
    else:
        risk_level = "LOW RISK"
        explanation = "Low-risk indicators detected."

    domain_intelligence = get_domain_intelligence(host)
    if domain_intelligence["status"] == "unavailable":
        indicators.append("Domain intelligence unavailable.")
    if model["dataset_status"] == "development-synthetic":
        indicators.append("The ML result is from a clearly identified development-only synthetic baseline.")

    return {
        "normalized": normalized,
        "features": features,
        "model": model,
        "domain_intelligence": domain_intelligence,
        "indicators": indicators,
        "analysis_method": model["method"],
        "risk_score": score,
        "risk_level": risk_level,
        "explanation": explanation,
    }
