from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import random
import sqlite3
from typing import Callable

from app.ml.payloads import extract_http_url
from app.scanner.qr_scanner import decode_qr
from app.security.analyzer import normalize_url

LABELS = {
    "benign": 0,
    "malicious": 1,
}
SUPPORTED_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp"}
BATCH_SIZE = 256


def _decode_qr_image(image_path: Path) -> tuple[Path, int, int, str, dict]:
    stat = image_path.stat()
    image_bytes = image_path.read_bytes()
    image_hash = hashlib.sha256(image_bytes).hexdigest()
    return (
        image_path,
        stat.st_size,
        stat.st_mtime_ns,
        image_hash,
        decode_qr(image_bytes),
    )


def _setup_cache(cache_path: Path) -> sqlite3.Connection:
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(cache_path)
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS decoded_qr (
            path TEXT PRIMARY KEY,
            size INTEGER NOT NULL,
            mtime_ns INTEGER NOT NULL,
            image_hash TEXT NOT NULL,
            found INTEGER NOT NULL,
            payloads TEXT NOT NULL,
            error TEXT
        )
        """
    )
    return connection


def _cached_decode(
    connection: sqlite3.Connection, image_path: Path, size: int, mtime_ns: int
) -> tuple[str, dict] | None:
    row = connection.execute(
        "SELECT size, mtime_ns, image_hash, found, payloads, error "
        "FROM decoded_qr WHERE path = ?",
        (str(image_path.resolve()),),
    ).fetchone()
    if row is None or row[0] != size or row[1] != mtime_ns:
        return None
    return row[2], {
        "found": bool(row[3]),
        "payloads": json.loads(row[4]),
        "error": row[5],
    }


def _save_cached_decodes(
    connection: sqlite3.Connection,
    entries: list[tuple[Path, int, int, str, dict]],
) -> None:
    connection.executemany(
        """
        INSERT OR REPLACE INTO decoded_qr
            (path, size, mtime_ns, image_hash, found, payloads, error)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                str(path.resolve()),
                size,
                mtime_ns,
                image_hash,
                int(decoded["found"]),
                json.dumps(decoded["payloads"]),
                decoded.get("error"),
            )
            for path, size, mtime_ns, image_hash, decoded in entries
        ],
    )
    connection.commit()


def load_qr_image_dataset(
    dataset_dir: Path,
    max_images_per_folder: int | None = None,
    cache_path: Path | None = None,
    progress: Callable[[str], None] | None = None,
) -> tuple[list[dict], dict]:
    if not dataset_dir.is_dir():
        raise FileNotFoundError(f"Dataset directory does not exist: {dataset_dir}")
    if max_images_per_folder is not None and max_images_per_folder < 1:
        raise ValueError("max_images_per_folder must be greater than zero.")

    cache = _setup_cache(cache_path) if cache_path else None
    records: list[dict] = []
    summary: dict = {"folders": {}, "skipped": Counter()}
    seen_payloads: dict[str, int] = {}
    conflicting_payloads: set[str] = set()
    seen_images: dict[str, tuple[int, str | None]] = {}

    class_folders = [
        (folder, label)
        for folder in dataset_dir.iterdir()
        if folder.is_dir()
        for class_name, label in LABELS.items()
        if class_name in folder.name.lower()
    ]
    if {label for _, label in class_folders} != {0, 1}:
        if cache:
            cache.close()
        raise ValueError(
            "Expected folders whose names identify both benign and malicious labels."
        )

    executor = ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 1))
    try:
        for folder, label in sorted(class_folders):
            all_files = sorted(path for path in folder.rglob("*") if path.is_file())
            all_image_paths = [
                path for path in all_files
                if path.suffix.lower() in SUPPORTED_EXTENSIONS
            ]
            image_paths = all_image_paths
            if max_images_per_folder is not None and len(image_paths) > max_images_per_folder:
                image_paths = sorted(
                    random.Random(42).sample(image_paths, max_images_per_folder)
                )
            folder_summary = {
                "label": "malicious" if label else "benign",
                "images": len(all_image_paths),
                "images_selected": len(image_paths),
                "unsupported_files": len(all_files) - len(all_image_paths),
                "formats": dict(Counter(path.suffix.lower() for path in all_image_paths)),
                "decoded": 0,
                "url_payloads": 0,
                "wrapped_url_payloads": 0,
                "truncated_url_payloads": 0,
                "cached_images": 0,
            }
            if progress:
                progress(
                    f"Scanning {folder.name}: {len(image_paths)} of "
                    f"{len(all_image_paths)} supported images."
                )

            for offset in range(0, len(image_paths), BATCH_SIZE):
                batch = image_paths[offset:offset + BATCH_SIZE]
                decoded_by_path: dict[Path, tuple[str, dict]] = {}
                pending: list[Path] = []
                pending_stat: dict[Path, tuple[int, int]] = {}

                for image_path in batch:
                    stat = image_path.stat()
                    cached = (
                        _cached_decode(cache, image_path, stat.st_size, stat.st_mtime_ns)
                        if cache
                        else None
                    )
                    if cached is None:
                        pending.append(image_path)
                        pending_stat[image_path] = (stat.st_size, stat.st_mtime_ns)
                    else:
                        decoded_by_path[image_path] = cached
                        folder_summary["cached_images"] += 1

                decoded_entries = list(executor.map(_decode_qr_image, pending))
                for entry in decoded_entries:
                    image_path, _, _, image_hash, decoded = entry
                    decoded_by_path[image_path] = (image_hash, decoded)
                if cache and decoded_entries:
                    cache_entries = [
                        (
                            path,
                            *pending_stat[path],
                            image_hash,
                            decoded,
                        )
                        for path, _, _, image_hash, decoded in decoded_entries
                    ]
                    _save_cached_decodes(cache, cache_entries)

                for image_path in batch:
                    image_hash, decoded = decoded_by_path[image_path]
                    if not decoded["found"] or not decoded["payloads"]:
                        error = decoded.get("error", "")
                        key = (
                            "invalid_images"
                            if "not a readable image" in error.lower()
                            else "undecodable_qr_codes"
                        )
                        summary["skipped"][key] += 1
                    else:
                        folder_summary["decoded"] += 1
                        if len(decoded["payloads"]) != 1:
                            summary["skipped"]["multiple_qr_codes"] += 1

                    previous_image = seen_images.get(image_hash)
                    if previous_image is not None:
                        summary["skipped"]["duplicate_images"] += 1
                        previous_label, previous_payload = previous_image
                        if previous_label != label:
                            summary["skipped"]["conflicting_duplicate_images"] += 1
                            if previous_payload:
                                records = [
                                    record for record in records
                                    if record["url"] != previous_payload
                                ]
                                seen_payloads.pop(previous_payload, None)
                                conflicting_payloads.add(previous_payload)
                        continue
                    seen_images[image_hash] = (label, None)

                    if not decoded["found"] or not decoded["payloads"]:
                        continue
                    if len(decoded["payloads"]) != 1:
                        continue
                    raw_payload = decoded["payloads"][0]
                    payload, truncated = extract_http_url(raw_payload)
                    if payload is None:
                        summary["skipped"]["not_http_url"] += 1
                        continue

                    normalized = normalize_url(payload)
                    if normalized["scheme"] not in {"http", "https"} or not normalized["hostname"]:
                        summary["skipped"]["not_http_url"] += 1
                        continue

                    folder_summary["url_payloads"] += 1
                    if payload != raw_payload.strip():
                        folder_summary["wrapped_url_payloads"] += 1
                    if truncated:
                        folder_summary["truncated_url_payloads"] += 1
                    if payload in conflicting_payloads:
                        summary["skipped"]["conflicting_duplicate_labels"] += 1
                        continue

                    previous_label = seen_payloads.get(payload)
                    if previous_label is not None:
                        if previous_label != label:
                            summary["skipped"]["conflicting_duplicate_labels"] += 1
                            records = [
                                record for record in records if record["url"] != payload
                            ]
                            seen_payloads.pop(payload, None)
                            conflicting_payloads.add(payload)
                        else:
                            summary["skipped"]["duplicate_urls"] += 1
                        continue

                    seen_payloads[payload] = label
                    seen_images[image_hash] = (label, payload)
                    records.append({
                        "url": payload,
                        "label": label,
                        "domain_group": normalized["registrable_domain"] or normalized["hostname"],
                    })

                if progress and (offset + len(batch)) % 1024 < BATCH_SIZE:
                    progress(
                        f"Processed {min(offset + len(batch), len(image_paths))}/"
                        f"{len(image_paths)} images in {folder.name}."
                    )
            summary["folders"][folder.name] = folder_summary
    finally:
        executor.shutdown(wait=True)
        if cache:
            cache.close()

    summary["skipped"] = dict(summary["skipped"])
    summary["total_images"] = sum(
        folder["images"] for folder in summary["folders"].values()
    )
    summary["image_counts_by_label"] = {
        label: sum(
            folder["images"]
            for folder in summary["folders"].values()
            if folder["label"] == label
        )
        for label in ("benign", "malicious")
    }
    summary["selected_image_counts_by_label"] = {
        label: sum(
            folder["images_selected"]
            for folder in summary["folders"].values()
            if folder["label"] == label
        )
        for label in ("benign", "malicious")
    }
    summary["usable_samples"] = len(records)
    summary["label_counts"] = {
        "benign": sum(record["label"] == 0 for record in records),
        "malicious": sum(record["label"] == 1 for record in records),
    }
    summary["unique_domain_groups"] = len({record["domain_group"] for record in records})
    summary["image_duplicates"] = summary["skipped"].get("duplicate_images", 0)
    summary["image_conflicts"] = summary["skipped"].get(
        "conflicting_duplicate_images", 0
    )
    summary["url_duplicates"] = summary["skipped"].get("duplicate_urls", 0)
    summary["readable_images"] = (
        summary["total_images"] - summary["skipped"].get("invalid_images", 0)
    )
    summary["valid_images"] = summary["readable_images"]
    summary["invalid_images"] = summary["skipped"].get("invalid_images", 0)
    summary["successfully_decoded_images"] = sum(
        folder["decoded"] for folder in summary["folders"].values()
    )
    summary["undecodable_qr_codes"] = summary["skipped"].get(
        "undecodable_qr_codes", 0
    )
    summary["multiple_qr_code_images"] = summary["skipped"].get(
        "multiple_qr_codes", 0
    )
    return records, summary
