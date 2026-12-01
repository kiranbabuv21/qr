import math
import re
from urllib.parse import urlparse


SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rebrand.ly"}
SUSPICIOUS_TLD = {"zip", "click", "country", "work", "top", "gq", "tk", "ml", "cf", "buzz", "xyz"}
SUSPICIOUS_WORDS = ("login", "verify", "secure", "account", "update", "password", "bank", "signin", "confirm")
FEATURE_NAMES = (
    "url_length", "host_length", "path_length", "query_length", "dots", "hyphens",
    "underscores", "digits", "special_chars", "subdomains", "longest_host_label",
    "is_ip", "uses_https", "punycode", "unicode_host", "at_symbol", "suspicious_tld",
    "shortener", "embedded_credentials", "unusual_port", "encoded", "suspicious_words",
    "login_pattern", "redirect_pattern",
)


def _registrable_domain(host: str) -> str:
    if not host:
        return ""
    parts = host.rstrip(".").split(".")
    if len(parts) <= 2:
        return host.lower()
    return ".".join(parts[-2:])


def extract_url_features(url: str) -> dict:
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
    except Exception:
        parsed = urlparse("")
        host = ""

    path = parsed.path or ""
    query = parsed.query or ""
    length = len(url)
    dots = host.count(".")
    digits = sum(char.isdigit() for char in host)
    is_ip = bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host))
    encoded = bool(re.search(r"%(?:[0-9A-Fa-f]{2})", url))
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    lower_url = url.lower()
    labels = host.split(".")
    try:
        port = parsed.port
    except (ValueError, AttributeError):
        port = None
    return {
        "url_length": length,
        "host_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "dots": dots,
        "hyphens": host.count("-"),
        "underscores": host.count("_"),
        "digits": digits,
        "special_chars": sum(not char.isalnum() and not char.isspace() for char in url),
        "subdomains": max(dots - 1, 0),
        "longest_host_label": max((len(label) for label in labels), default=0),
        "is_ip": int(is_ip),
        "uses_https": int(parsed.scheme.lower() == "https"),
        "punycode": int(any(label.startswith("xn--") for label in labels)),
        "unicode_host": int(any(ord(char) > 127 for char in host)),
        "at_symbol": int("@" in url),
        "suspicious_tld": int(tld in SUSPICIOUS_TLD),
        "shortener": int(host in SHORTENERS),
        "embedded_credentials": int(parsed.username is not None or parsed.password is not None),
        "unusual_port": int(port not in (None, 80, 443)),
        "encoded": int(encoded),
        "suspicious_words": sum(word in lower_url for word in SUSPICIOUS_WORDS),
        "login_pattern": int(any(word in lower_url for word in ("login", "signin", "account"))),
        "redirect_pattern": int(any(word in lower_url for word in ("redirect", "redir", "url=", "next="))),
    }


def feature_vector(url: str) -> list[float]:
    features = extract_url_features(url)
    return [float(features[key]) for key in FEATURE_NAMES]
