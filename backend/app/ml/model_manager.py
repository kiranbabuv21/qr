import os
from pathlib import Path
from typing import Any

import joblib

from app.ml.features import FEATURE_NAMES, feature_vector

MODEL_PATH = Path(
    os.getenv(
        "GHOSTLINK_MODEL",
        Path(__file__).resolve().parents[2] / "models" / "url_model.joblib",
    )
)
_model: Any | None = None
_model_mtime_ns: int | None = None
_model_error: str | None = None


def ensure_model() -> bool:
    global _model, _model_error, _model_mtime_ns
    try:
        model_mtime_ns = MODEL_PATH.stat().st_mtime_ns
    except FileNotFoundError:
        _model = None
        _model_mtime_ns = None
        _model_error = None
        return False

    if _model_mtime_ns == model_mtime_ns:
        return _model is not None

    try:
        candidate = joblib.load(MODEL_PATH)
    except Exception as exc:
        raise RuntimeError(f"Unable to load the trained model from {MODEL_PATH}.") from exc
    if not callable(getattr(candidate, "predict_proba", None)):
        raise RuntimeError(f"The model at {MODEL_PATH} does not support probability predictions.")
    expected_features = len(FEATURE_NAMES)
    model_features = getattr(candidate, "n_features_in_", expected_features)
    metadata = getattr(candidate, "_ghostlink_metadata", {})
    preprocessing = metadata.get("preprocessing") if isinstance(metadata, dict) else None
    saved_features = (
        preprocessing.get("feature_names")
        if isinstance(preprocessing, dict)
        else None
    )
    if model_features != expected_features or (
        saved_features is not None and saved_features != list(FEATURE_NAMES)
    ):
        _model = None
        _model_mtime_ns = model_mtime_ns
        mismatch = (
            f"{model_features} saved features, {expected_features} current features"
            if model_features != expected_features
            else "the saved feature names or order do not match"
        )
        _model_error = (
            f"The saved model feature schema does not match the application "
            f"({mismatch}). "
            "Retrain the model."
        )
        return False
    _model = candidate
    _model_mtime_ns = model_mtime_ns
    _model_error = None
    return True


def _metadata() -> dict:
    if _model is None:
        return {}
    value = getattr(_model, "_ghostlink_metadata", {})
    return value if isinstance(value, dict) else {}


def _model_details() -> dict:
    metadata = _metadata()
    return {
        "loaded": _model is not None,
        "model_type": (
            getattr(_model, "_ghostlink_model_type", type(_model).__name__)
            if _model is not None
            else None
        ),
        "dataset_status": "model-incompatible" if _model_error else (
            getattr(_model, "_ghostlink_dataset_status", "metadata-unavailable")
            if _model is not None else "not-trained"
        ),
        "error": _model_error,
        "model_version": metadata.get("model_version"),
        "dataset_version": metadata.get("dataset_version"),
        "trained_at": metadata.get("trained_at"),
        "dataset_size": metadata.get("dataset_size"),
        "class_distribution": metadata.get("class_distribution"),
        "splits": metadata.get("splits"),
        "evaluation": metadata.get(
            "evaluation", getattr(_model, "_ghostlink_evaluation", None)
        ),
    }


def predict(url: str) -> dict:
    if not ensure_model():
        return {
            "probability": None,
            "confidence": None,
            "label": "unavailable",
            "prediction": "unavailable",
            "method": "rules-only",
            **_model_details(),
        }

    model = _model
    if model is None:
        return {
            "probability": None,
            "confidence": None,
            "label": "unavailable",
            "prediction": "unavailable",
            "method": "rules-only",
            **_model_details(),
        }

    classes = list(model.classes_)
    if 1 not in classes:
        raise RuntimeError(f"The model at {MODEL_PATH} has no malicious class.")
    positive_index = classes.index(1)
    probability = float(model.predict_proba([feature_vector(url)])[0][positive_index])
    prediction = "MALICIOUS" if probability >= 0.5 else "BENIGN"
    confidence = probability if prediction == "MALICIOUS" else 1.0 - probability
    return {
        "probability": round(probability, 6),
        "confidence": round(confidence, 6),
        "label": prediction.lower(),
        "prediction": prediction,
        "method": "model-and-rules",
        **_model_details(),
    }


def model_status() -> dict:
    ensure_model()
    return _model_details()
