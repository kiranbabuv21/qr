"""Train and evaluate the URL model on locally supplied QR image datasets.

The script decodes QR images locally and never visits decoded destinations.
Folder names must include "benign" or "malicious".
"""
import argparse
import hashlib
import json
import logging
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

from app.ml.dataset_loader import load_qr_image_dataset
from app.ml.features import FEATURE_NAMES, feature_vector

BACKEND_DIR = Path(__file__).resolve().parents[1]
DEFAULT_DATASET = BACKEND_DIR.parent / "dataset"
MODEL_PATH = BACKEND_DIR / "models" / "url_model.joblib"
METADATA_PATH = BACKEND_DIR / "models" / "model_metadata.json"
REPORT_PATH = BACKEND_DIR / "reports" / "model_evaluation.json"
LOG_PATH = BACKEND_DIR / "reports" / "training.log"
CACHE_PATH = BACKEND_DIR / "data" / "qr_dataset_cache.sqlite3"
RANDOM_STATE = 42


def report_path(path: Path) -> str:
    resolved = path.resolve()
    try:
        return resolved.relative_to(BACKEND_DIR.parent.resolve()).as_posix()
    except ValueError:
        return path.name


def split_by_domain(
    groups: np.ndarray, labels: np.ndarray
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    indices = np.arange(len(groups))
    outer = StratifiedGroupKFold(
        n_splits=5, shuffle=True, random_state=RANDOM_STATE
    )
    train_validation, test = next(outer.split(indices, labels, groups=groups))
    inner = StratifiedGroupKFold(
        n_splits=4, shuffle=True, random_state=RANDOM_STATE + 1
    )
    train_relative, validation_relative = next(
        inner.split(
            train_validation,
            labels[train_validation],
            groups=groups[train_validation],
        )
    )
    train = train_validation[train_relative]
    validation = train_validation[validation_relative]

    train_domains = set(groups[train])
    validation_domains = set(groups[validation])
    test_domains = set(groups[test])
    if train_domains & validation_domains or train_domains & test_domains or validation_domains & test_domains:
        raise RuntimeError("Domain-group leakage detected between data splits.")
    if any(len(np.unique(labels[split])) < 2 for split in (train, validation, test)):
        raise ValueError("A domain-separated split lacks one of the classes.")
    return train, validation, test


def candidate_models() -> dict:
    return {
        "logistic_regression": make_pipeline(
            StandardScaler(),
            LogisticRegression(class_weight="balanced", max_iter=1500, random_state=RANDOM_STATE),
        ),
        "decision_tree": DecisionTreeClassifier(
            class_weight="balanced", min_samples_leaf=3, random_state=RANDOM_STATE
        ),
        "random_forest": RandomForestClassifier(
            n_estimators=300,
            class_weight="balanced",
            min_samples_leaf=2,
            n_jobs=-1,
            random_state=RANDOM_STATE,
        ),
        "hist_gradient_boosting": HistGradientBoostingClassifier(
            max_iter=150,
            l2_regularization=1.0,
            random_state=RANDOM_STATE,
        ),
    }


def evaluate(model, features: np.ndarray, labels: np.ndarray) -> dict:
    probabilities = model.predict_proba(features)[:, 1]
    predictions = probabilities >= 0.5
    tn, fp, fn, tp = confusion_matrix(labels, predictions, labels=[0, 1]).ravel()
    class_metrics = {}
    for label, name in ((0, "benign"), (1, "malicious")):
        class_predictions = predictions == bool(label)
        class_labels = labels == label
        class_metrics[name] = {
            "precision": float(
                precision_score(class_labels, class_predictions, zero_division=0)
            ),
            "recall": float(
                recall_score(class_labels, class_predictions, zero_division=0)
            ),
            "f1": float(f1_score(class_labels, class_predictions, zero_division=0)),
            "support": int(np.sum(class_labels)),
        }
    return {
        "accuracy": float(accuracy_score(labels, predictions)),
        "precision": float(precision_score(labels, predictions, zero_division=0)),
        "recall": float(recall_score(labels, predictions, zero_division=0)),
        "f1": float(f1_score(labels, predictions, zero_division=0)),
        "false_positive_rate": float(fp / (fp + tn)) if fp + tn else 0.0,
        "false_negative_rate": float(fn / (fn + tp)) if fn + tp else 0.0,
        "roc_auc": float(roc_auc_score(labels, probabilities)),
        "pr_auc": float(average_precision_score(labels, probabilities)),
        "confusion_matrix": {
            "labels": ["benign", "malicious"],
            "values": [[int(tn), int(fp)], [int(fn), int(tp)]],
        },
        "per_class": class_metrics,
        "test_samples": int(len(labels)),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset-dir", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--max-images-per-folder", type=int)
    parser.add_argument("--cache-path", type=Path, default=CACHE_PATH)
    parser.add_argument("--model-path", type=Path, default=MODEL_PATH)
    parser.add_argument("--metadata-path", type=Path, default=METADATA_PATH)
    parser.add_argument("--report-path", type=Path, default=REPORT_PATH)
    args = parser.parse_args()

    args.report_path.parent.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=[
            logging.FileHandler(LOG_PATH, encoding="utf-8"),
            logging.StreamHandler(),
        ],
        force=True,
    )
    logging.info("Starting QR dataset training from %s", args.dataset_dir.resolve())
    if args.max_images_per_folder is not None:
        logging.warning(
            "Sampling at most %s images per folder; this is not a full-dataset run.",
            args.max_images_per_folder,
        )
    records, dataset_summary = load_qr_image_dataset(
        args.dataset_dir,
        max_images_per_folder=args.max_images_per_folder,
        cache_path=args.cache_path,
        progress=logging.info,
    )
    if dataset_summary["usable_samples"] < 20:
        raise ValueError("Fewer than 20 usable URL samples were decoded; refusing to train.")

    urls = [record["url"] for record in records]
    labels = np.asarray([record["label"] for record in records], dtype=int)
    groups = np.asarray([record["domain_group"] for record in records])
    features = np.asarray([feature_vector(url) for url in urls], dtype=float)
    dataset_digest = hashlib.sha256()
    for record in sorted(records, key=lambda item: (item["label"], item["url"])):
        dataset_digest.update(
            f'{record["label"]}\0{record["url"]}\n'.encode("utf-8")
        )
    dataset_version = f"sha256:{dataset_digest.hexdigest()}"
    train_indices, validation_indices, test_indices = split_by_domain(groups, labels)

    candidates = candidate_models()
    validation_results = {}
    for name, model in candidates.items():
        logging.info("Fitting %s on %s samples.", name, len(train_indices))
        model.fit(features[train_indices], labels[train_indices])
        validation_results[name] = evaluate(model, features[validation_indices], labels[validation_indices])
        logging.info(
            "%s validation metrics: %s",
            name,
            json.dumps(validation_results[name], sort_keys=True),
        )

    # Select on validation only: prioritize balanced F1, then recall and precision.
    selected_name = max(
        validation_results,
        key=lambda name: (
            validation_results[name]["f1"],
            validation_results[name]["recall"],
            validation_results[name]["precision"],
        ),
    )
    # Refit the selected configuration on train + validation after final model choice.
    final_model = candidate_models()[selected_name]
    fit_indices = np.concatenate((train_indices, validation_indices))
    final_model.fit(features[fit_indices], labels[fit_indices])
    final_test_results = evaluate(final_model, features[test_indices], labels[test_indices])

    trained_at = datetime.now(timezone.utc).isoformat()
    split_label_counts = {
        split_name: {
            "benign": int(np.sum(labels[indices] == 0)),
            "malicious": int(np.sum(labels[indices] == 1)),
        }
        for split_name, indices in (
            ("train", train_indices),
            ("validation", validation_indices),
            ("test", test_indices),
        )
    }
    metadata = {
        "model_version": f"ghostlink-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}",
        "trained_at": trained_at,
        "model_type": selected_name,
        "dataset_version": dataset_version,
        "dataset_size": int(len(records)),
        "class_distribution": dataset_summary["label_counts"],
        "class_labels": {"0": "benign", "1": "malicious"},
        "training_backend": "scikit-learn CPU",
        "preprocessing": {
            "features": "app.ml.features.feature_vector",
            "feature_names": list(FEATURE_NAMES),
            "url_extraction": "app.ml.payloads.extract_http_url",
            "probability_threshold": 0.5,
        },
        "splits": {
            "train_samples": int(len(train_indices)),
            "validation_samples": int(len(validation_indices)),
            "test_samples": int(len(test_indices)),
            "class_distribution": split_label_counts,
        },
        "evaluation": final_test_results,
    }
    args.model_path.parent.mkdir(parents=True, exist_ok=True)
    setattr(final_model, "_ghostlink_synthetic", False)
    setattr(final_model, "_ghostlink_dataset_status", "user-provided-qr-images")
    setattr(final_model, "_ghostlink_model_type", selected_name)
    setattr(final_model, "_ghostlink_evaluation", final_test_results)
    setattr(final_model, "_ghostlink_metadata", metadata)
    fd, temporary_name = tempfile.mkstemp(prefix="ghostlink-model-", suffix=".joblib", dir=args.model_path.parent)
    os.close(fd)
    try:
        joblib.dump(final_model, temporary_name)
        os.replace(temporary_name, args.model_path)
    finally:
        if os.path.exists(temporary_name):
            os.unlink(temporary_name)

    all_domains = set(groups)
    split_summary = {
        "train": {"samples": int(len(train_indices)), "domains": len(set(groups[train_indices]))},
        "validation": {"samples": int(len(validation_indices)), "domains": len(set(groups[validation_indices]))},
        "test": {"samples": int(len(test_indices)), "domains": len(set(groups[test_indices]))},
        "unique_domains_total": len(all_domains),
    }
    report = {
        "trained_at": trained_at,
        "model_version": metadata["model_version"],
        "dataset_version": dataset_version,
        "model_type": selected_name,
        "training_backend": metadata["training_backend"],
        "dataset_directory": report_path(args.dataset_dir),
        "dataset_provenance": "Not supplied; dataset origin and license are unverified.",
        "label_source": "Folder names containing benign or malicious; labels are assumed, not independently verified.",
        "collection_method": "Local QR image decoding only. Decoded URLs were never visited.",
        "dataset": dataset_summary,
        "decode_cache": report_path(args.cache_path),
        "class_labels": metadata["class_labels"],
        "split_method": "StratifiedGroupKFold by registrable domain; validation selected model; held-out test used once for final reporting.",
        "splits": split_summary,
        "split_class_distribution": split_label_counts,
        "selection_metric": "Validation F1, then recall, then precision at a fixed 0.5 probability threshold.",
        "validation_by_model": validation_results,
        "selected_model": selected_name,
        "held_out_test": final_test_results,
        "limitations": [
            "Folder names define labels and may not represent verified ground truth.",
            "Dataset provenance, licensing, and representativeness were not provided.",
            "URL-only features cannot verify the actual safety of a destination.",
            "These results are for this supplied dataset and are not a real-world accuracy claim.",
        ],
    }
    args.report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    args.metadata_path.parent.mkdir(parents=True, exist_ok=True)
    args.metadata_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    logging.info(
        "Training complete: %s usable samples; selected %s; held-out test %s",
        len(records),
        selected_name,
        json.dumps(final_test_results, sort_keys=True),
    )
    print(json.dumps({
        "dataset": dataset_summary,
        "splits": split_summary,
        "validation_by_model": validation_results,
        "selected_model": selected_name,
        "held_out_test": final_test_results,
        "model_path": str(args.model_path),
        "report_path": str(args.report_path),
    }, indent=2))


if __name__ == "__main__":
    main()
