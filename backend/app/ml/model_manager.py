import os
from pathlib import Path

import joblib
from sklearn.linear_model import LogisticRegression

from app.ml.features import feature_vector

MODEL_PATH = Path(os.getenv("GHOSTLINK_MODEL", Path(__file__).resolve().parents[2] / "models" / "url_model.joblib"))
MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)

_model = None
_synthetic = False


def ensure_model() -> None:
    global _model, _synthetic
    if MODEL_PATH.exists():
        try:
            _model = joblib.load(MODEL_PATH)
            _synthetic = getattr(_model, "_ghostlink_synthetic", False)
            return
        except Exception:
            _model = None

    # Clearly identified development-only baseline trained from safe synthetic examples.
    benign = [
        "https://example.com/", "https://openai.com/", "https://github.com/",
        "https://microsoft.com/account", "https://wikipedia.org/wiki/Security",
        "https://company.example/about", "https://news.example/latest",
        "http://example.org/docs", "https://example.net/products?id=1",
        "https://bank.example/help",
    ]
    malicious = [
        "http://192.168.1.1/login", "http://paypal-security.example.com/verify",
        "https://account-update.example.xyz/signin",
        "http://bit.ly/login?redirect=next", "https://secure-bank.example.top/password",
        "http://10.0.0.1/update-account", "https://microsoft-login.example.click/confirm",
        "https://amazon.verify.example.work/account",
        "http://user:pass@example.com/login",
        "https://login.example.gq/password?id=1",
    ]
    training_urls = benign + malicious
    labels = [0] * len(benign) + [1] * len(malicious)
    _model = LogisticRegression(max_iter=500, class_weight="balanced", random_state=42)
    _model.fit([feature_vector(url) for url in training_urls], labels)
    setattr(_model, "_ghostlink_synthetic", True)
    joblib.dump(_model, MODEL_PATH)
    _synthetic = True


def predict(url: str) -> dict:
    ensure_model()
    probability = float(_model.predict_proba([feature_vector(url)])[0][1])
    return {
        "probability": round(probability, 4),
        "label": "suspicious" if probability >= 0.5 else "benign",
        "model_type": getattr(_model, "_ghostlink_model_type", "LogisticRegression"),
        "dataset_status": getattr(
            _model,
            "_ghostlink_dataset_status",
            "development-synthetic" if _synthetic else "external-or-trained-model",
        ),
    }


def model_status() -> dict:
    ensure_model()
    return {
        "loaded": _model is not None,
        "model_type": getattr(_model, "_ghostlink_model_type", "LogisticRegression"),
        "dataset_status": getattr(
            _model,
            "_ghostlink_dataset_status",
            "development-synthetic" if _synthetic else "external-or-trained-model",
        ),
        "evaluation": getattr(_model, "_ghostlink_evaluation", "pending"),
    }
