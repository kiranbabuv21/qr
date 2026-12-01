from app.ml.features import extract_url_features
from app.security.analyzer import analyze_url, classify_payload, normalize_url


def test_payload_classification_does_not_execute_urls():
    assert classify_payload("https://example.com") == "URL"
    assert classify_payload("WIFI:S:Demo;T:WPA;P:secret;;") == "Wi-Fi configuration"
    assert classify_payload("hello world") == "Plain text"


def test_url_normalization():
    normalized = normalize_url("https://User:pass@paypal-security.example.com/login?id=1")
    assert normalized["hostname"] == "paypal-security.example.com"
    assert normalized["registrable_domain"] == "example.com"
    assert normalized["embedded_credentials"] is True


def test_suspicious_url_has_evidence():
    result = analyze_url("http://paypal-security.example.xyz/login")
    assert result["risk_score"] > 0
    assert result["indicators"]
    assert "HTTP instead of HTTPS" in " ".join(result["indicators"])


def test_private_ip_is_blocked():
    result = analyze_url("http://127.0.0.1/login")
    assert result["domain_intelligence"]["status"] == "blocked"
    assert any("private or local" in item.lower() for item in result["indicators"])


def test_url_features_cover_punycode_encoding_and_unusual_ports():
    features = extract_url_features(
        "http://user@xn--bcher-kva.example:8080/account%2Flogin"
    )

    assert features["punycode"] == 1
    assert features["at_symbol"] == 1
    assert features["encoded"] == 1
    assert features["unusual_port"] == 1
