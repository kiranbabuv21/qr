from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import random
import re

from app.scanner.qr_scanner import decode_qr
from app.security.analyzer import classify_payload, normalize_url

LABELS = {
    "benign": 0,
    "malicious": 1,
}
SERIES_URL = re.compile(
    r"^\s*\d+\s+(https?://\S+)\s*\nName: url, dtype: object\s*$"
)


def _decode_qr_image(image_path: Path) -> tuple[Path, dict]:
    return image_path, decode_qr(image_path.read_bytes())


def _extract_http_url(payload: str) -> tuple[str | None, bool]:
    value = payload.strip()
    if classify_payload(value) == "URL":
        return value, False

    match = SERIES_URL.fullmatch(value)
    if not match:
        return None, False

    url = match.group(1)
    truncated = url.endswith("...")
    if truncated:
        url = url[:-3]
    return url, truncated


def load_qr_image_dataset(
    dataset_dir: Path, max_images_per_folder: int | None = None
) -> tuple[list[dict], dict]:
    if not dataset_dir.is_dir():
        raise FileNotFoundError(f"Dataset directory does not exist: {dataset_dir}")
    if max_images_per_folder is not None and max_images_per_folder < 1:
        raise ValueError("max_images_per_folder must be greater than zero.")

    records: list[dict] = []
    summary: dict = {"folders": {}, "skipped": Counter()}
    seen_payloads: dict[str, int] = {}

    class_folders = [
        (folder, label)
        for folder in dataset_dir.iterdir()
        if folder.is_dir()
        for class_name, label in LABELS.items()
        if class_name in folder.name.lower()
    ]
    if {label for _, label in class_folders} != {0, 1}:
        raise ValueError(
            "Expected folders whose names identify both benign and malicious labels."
        )

    for folder, label in sorted(class_folders):
        all_image_paths = sorted(
            path for path in folder.rglob("*")
            if path.is_file() and path.suffix.lower() in {".png", ".jpg", ".jpeg", ".webp"}
        )
        image_paths = all_image_paths
        if max_images_per_folder is not None and len(image_paths) > max_images_per_folder:
            image_paths = sorted(
                random.Random(42).sample(image_paths, max_images_per_folder)
            )
        folder_summary = {
            "label": "malicious" if label else "benign",
            "images": len(all_image_paths),
            "images_selected": len(image_paths),
            "decoded": 0,
            "url_payloads": 0,
            "wrapped_url_payloads": 0,
            "truncated_url_payloads": 0,
        }
        with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 1)) as executor:
            decoded_images = executor.map(_decode_qr_image, image_paths)
            for image_path, decoded in decoded_images:
                if not decoded["found"] or not decoded["payloads"]:
                    summary["skipped"]["decode_failed"] += 1
                    continue
                folder_summary["decoded"] += 1
                if len(decoded["payloads"]) != 1:
                    summary["skipped"]["multiple_qr_codes"] += 1
                    continue
                payload, truncated = _extract_http_url(decoded["payloads"][0])
                if payload is None:
                    summary["skipped"]["not_http_url"] += 1
                    continue
                normalized = normalize_url(payload)
                if normalized["scheme"] not in {"http", "https"} or not normalized["hostname"]:
                    summary["skipped"]["not_http_url"] += 1
                    continue

                folder_summary["url_payloads"] += 1
                if SERIES_URL.fullmatch(decoded["payloads"][0].strip()):
                    folder_summary["wrapped_url_payloads"] += 1
                if truncated:
                    folder_summary["truncated_url_payloads"] += 1
                previous_label = seen_payloads.get(payload)
                if previous_label is not None:
                    if previous_label != label:
                        summary["skipped"]["conflicting_duplicate_labels"] += 1
                        records = [record for record in records if record["url"] != payload]
                        seen_payloads.pop(payload, None)
                    else:
                        summary["skipped"]["duplicate_urls"] += 1
                    continue

                seen_payloads[payload] = label
                records.append({
                    "url": payload,
                    "label": label,
                    "domain_group": normalized["registrable_domain"] or normalized["hostname"],
                })
        summary["folders"][folder.name] = folder_summary

    summary["skipped"] = dict(summary["skipped"])
    summary["usable_samples"] = len(records)
    summary["label_counts"] = {
        "benign": sum(record["label"] == 0 for record in records),
        "malicious": sum(record["label"] == 1 for record in records),
    }
    summary["unique_domain_groups"] = len({record["domain_group"] for record in records})
    return records, summary
