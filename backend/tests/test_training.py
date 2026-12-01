from pathlib import Path

import cv2
import numpy as np
from sklearn.linear_model import LogisticRegression

from app.ml.dataset_loader import load_qr_image_dataset
from scripts.train_model import evaluate, split_by_domain


def test_dataset_loader_reads_benign_and_malicious_qr_folders(tmp_path: Path):
    for folder_name, payload in (
        ("benign", "https://safe.example/path"),
        ("malicious", "https://unsafe.example/path"),
    ):
        folder = tmp_path / folder_name
        folder.mkdir()
        image = cv2.QRCodeEncoder_create().encode(payload)
        success, encoded = cv2.imencode(".png", image)
        assert success
        (folder / "sample.png").write_bytes(encoded.tobytes())

    records, summary = load_qr_image_dataset(tmp_path)

    assert summary["usable_samples"] == 2
    assert summary["label_counts"] == {"benign": 1, "malicious": 1}
    assert {record["url"]: record["label"] for record in records} == {
        "https://safe.example/path": 0,
        "https://unsafe.example/path": 1,
    }


def test_dataset_loader_extracts_urls_from_series_qr_payloads(tmp_path: Path):
    payloads = {
        "benign": "17    https://safe.example/a/b/...\nName: url, dtype: object",
        "malicious": "23    http://unsafe.example/path\nName: url, dtype: object",
    }
    for folder_name, payload in payloads.items():
        folder = tmp_path / folder_name
        folder.mkdir()
        image = cv2.QRCodeEncoder_create().encode(payload)
        success, encoded = cv2.imencode(".png", image)
        assert success
        (folder / "sample.png").write_bytes(encoded.tobytes())

    records, summary = load_qr_image_dataset(tmp_path)

    assert {record["url"]: record["label"] for record in records} == {
        "https://safe.example/a/b/": 0,
        "http://unsafe.example/path": 1,
    }
    assert summary["folders"]["benign"]["wrapped_url_payloads"] == 1
    assert summary["folders"]["benign"]["truncated_url_payloads"] == 1


def test_dataset_loader_uses_repeatable_per_folder_sample(tmp_path: Path):
    for folder_name, label in (("benign", "safe"), ("malicious", "unsafe")):
        folder = tmp_path / folder_name
        folder.mkdir()
        for index in range(2):
            image = cv2.QRCodeEncoder_create().encode(
                f"https://{label}{index}.example/path"
            )
            success, encoded = cv2.imencode(".png", image)
            assert success
            (folder / f"{index}.png").write_bytes(encoded.tobytes())

    first_records, summary = load_qr_image_dataset(
        tmp_path, max_images_per_folder=1
    )
    second_records, _ = load_qr_image_dataset(tmp_path, max_images_per_folder=1)

    assert first_records == second_records
    assert summary["usable_samples"] == 2
    assert all(
        details["images"] == 2 and details["images_selected"] == 1
        for details in summary["folders"].values()
    )


def test_dataset_loader_reports_corrupt_duplicate_images_and_cache_hits(tmp_path: Path):
    benign = tmp_path / "benign"
    malicious = tmp_path / "malicious"
    benign.mkdir()
    malicious.mkdir()
    image = cv2.QRCodeEncoder_create().encode("https://safe.example/path")
    success, encoded = cv2.imencode(".png", image)
    assert success
    image_bytes = encoded.tobytes()
    (benign / "first.png").write_bytes(image_bytes)
    (benign / "duplicate.png").write_bytes(image_bytes)
    (benign / "corrupt.png").write_bytes(b"not an image")

    malicious_image = cv2.QRCodeEncoder_create().encode("https://unsafe.example/path")
    success, malicious_encoded = cv2.imencode(".png", malicious_image)
    assert success
    (malicious / "sample.png").write_bytes(malicious_encoded.tobytes())
    cache_path = tmp_path / "cache.sqlite3"

    first_records, first_summary = load_qr_image_dataset(
        tmp_path, cache_path=cache_path
    )
    second_records, second_summary = load_qr_image_dataset(
        tmp_path, cache_path=cache_path
    )

    assert first_records == second_records
    assert first_summary["image_duplicates"] == 1
    assert first_summary["skipped"]["invalid_images"] == 1
    assert first_summary["total_images"] == 4
    assert first_summary["valid_images"] == 3
    assert first_summary["invalid_images"] == 1
    assert sum(
        folder["cached_images"] for folder in second_summary["folders"].values()
    ) == 4


def test_conflicting_image_labels_are_excluded(tmp_path: Path):
    image = cv2.QRCodeEncoder_create().encode("https://example.test/path")
    success, encoded = cv2.imencode(".png", image)
    assert success
    for folder_name in ("benign", "malicious"):
        folder = tmp_path / folder_name
        folder.mkdir()
        (folder / "same.png").write_bytes(encoded.tobytes())

    records, summary = load_qr_image_dataset(tmp_path)

    assert records == []
    assert summary["image_conflicts"] == 1
    assert summary["label_counts"] == {"benign": 0, "malicious": 0}


def test_domain_splits_have_no_group_leakage_and_keep_both_labels():
    groups = np.asarray([f"benign-{index}" for index in range(20)] + [f"malicious-{index}" for index in range(20)])
    labels = np.asarray([0] * 20 + [1] * 20)
    train, validation, test = split_by_domain(groups, labels)

    assert set(groups[train]).isdisjoint(groups[validation])
    assert set(groups[train]).isdisjoint(groups[test])
    assert set(groups[validation]).isdisjoint(groups[test])
    assert all(len(np.unique(labels[indices])) == 2 for indices in (train, validation, test))


def test_evaluation_reports_confusion_matrix_and_per_class_metrics():
    features = np.asarray([[0.0], [0.1], [0.9], [1.0]])
    labels = np.asarray([0, 0, 1, 1])
    model = LogisticRegression().fit(features, labels)

    metrics = evaluate(model, features, labels)

    assert metrics["test_samples"] == 4
    assert metrics["confusion_matrix"]["values"] == [[2, 0], [0, 2]]
    assert metrics["per_class"]["benign"]["support"] == 2
    assert metrics["per_class"]["malicious"]["support"] == 2
