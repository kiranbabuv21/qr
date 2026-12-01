import cv2
import joblib
import numpy as np
from fastapi.testclient import TestClient
from sklearn.linear_model import LogisticRegression

from app.main import app
from app.ml.model_manager import model_status, predict


def _encoded_qr(payload: str) -> bytes:
    image = cv2.QRCodeEncoder_create().encode(payload)
    success, encoded = cv2.imencode(".png", image)
    assert success
    return encoded.tobytes()


def test_cors_allows_frontend_on_port_5174():
    origin = "http://127.0.0.1:5174"
    with TestClient(app) as client:
        response = client.options(
            "/api/scan/payload",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type",
            },
        )

    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == origin


def test_image_scan_extracts_and_analyzes_dataset_series_url(monkeypatch):
    monkeypatch.setattr(
        "app.security.analyzer.get_domain_intelligence",
        lambda _host: {"status": "unavailable", "message": "Test DNS unavailable."},
    )
    raw_payload = "17    https://safe.example/a/b/...\nName: url, dtype: object"
    with TestClient(app) as client:
        response = client.post(
            "/api/scan/image?retain_history=false",
            files={"file": ("sample.png", _encoded_qr(raw_payload), "image/png")},
        )

    assert response.status_code == 200
    result = response.json()
    assert result["payload"] == raw_payload
    assert result["extracted_url"] == "https://safe.example/a/b/"
    assert result["url_truncated"] is True
    assert result["payload_type"] == "URL"
    if result["model"]["loaded"]:
        assert result["model"]["probability"] is not None
        assert 0 <= result["confidence"] <= 1
        assert result["prediction"] in {"BENIGN", "MALICIOUS"}
    else:
        assert result["model"]["probability"] is None
        assert result["confidence"] is None
        assert result["analysis_method"] == "rules-only"


def test_non_url_payload_does_not_get_a_model_confidence():
    with TestClient(app) as client:
        response = client.post(
            "/api/scan/payload",
            json={"payload": "plain text", "retain_history": False},
        )

    assert response.status_code == 200
    result = response.json()
    assert result["payload_type"] == "Plain text"
    assert result["confidence"] is None
    assert result["model"]["probability"] is None
    assert result["risk_level"] == "UNABLE TO VERIFY"


def test_missing_model_does_not_create_a_synthetic_prediction(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "app.ml.model_manager.MODEL_PATH", tmp_path / "missing.joblib"
    )

    status = model_status()
    prediction = predict("https://example.test/")

    assert status["loaded"] is False
    assert status["dataset_status"] == "not-trained"
    assert prediction["probability"] is None
    assert prediction["confidence"] is None
    assert prediction["method"] == "rules-only"


def test_model_with_outdated_feature_schema_is_not_used(tmp_path, monkeypatch):
    model_path = tmp_path / "outdated.joblib"
    old_model = LogisticRegression().fit(np.zeros((2, 20)), [0, 1])
    joblib.dump(old_model, model_path)
    monkeypatch.setattr("app.ml.model_manager.MODEL_PATH", model_path)

    status = model_status()
    prediction = predict("https://example.test/")

    assert status["loaded"] is False
    assert status["dataset_status"] == "model-incompatible"
    assert "20 saved features" in status["error"]
    assert prediction["probability"] is None


def test_undecodable_image_returns_no_prediction():
    with TestClient(app) as client:
        response = client.post(
            "/api/scan/image?retain_history=false",
            files={"file": ("broken.png", b"not an image", "image/png")},
        )

    assert response.status_code == 200
    result = response.json()
    assert result["scan_status"] == "decode_failed"
    assert result["prediction"] == "unavailable"
    assert result["confidence"] is None
    assert result["extracted_url"] is None
