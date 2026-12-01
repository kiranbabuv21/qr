import json
import os
import sqlite3
import tempfile
from pathlib import Path
from typing import Any

DEFAULT_DB_PATH = (
    Path(tempfile.gettempdir()) / "ghostlink.db"
    if os.getenv("VERCEL")
    else Path(__file__).resolve().parents[2] / "data" / "ghostlink.db"
)
DB_PATH = Path(os.getenv("GHOSTLINK_DB", DEFAULT_DB_PATH))
DB_PATH.parent.mkdir(parents=True, exist_ok=True)


def get_connection() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db() -> None:
    with get_connection() as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                payload_type TEXT NOT NULL,
                domain TEXT,
                risk_level TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                scan_status TEXT NOT NULL,
                result_json TEXT NOT NULL
            )
            """
        )


def save_scan(scan_id: str, created_at: str, payload_type: str, domain: str | None,
              risk_level: str, risk_score: int, scan_status: str, result: dict[str, Any]) -> None:
    with get_connection() as connection:
        connection.execute(
            """
            INSERT OR REPLACE INTO scans
            (id, created_at, payload_type, domain, risk_level, risk_score, scan_status, result_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (scan_id, created_at, payload_type, domain, risk_level, risk_score, scan_status,
             json.dumps(result, ensure_ascii=False)),
        )


def list_scans(search: str = "", risk: str = "") -> list[dict[str, Any]]:
    query = "SELECT * FROM scans WHERE 1=1"
    params: list[Any] = []
    if search:
        query += " AND (domain LIKE ? OR payload_type LIKE ?)"
        params.extend([f"%{search}%", f"%{search}%"])
    if risk:
        query += " AND risk_level = ?"
        params.append(risk)
    query += " ORDER BY created_at DESC LIMIT 500"
    with get_connection() as connection:
        rows = connection.execute(query, params).fetchall()
    return [dict(row) | {"result": json.loads(row["result_json"])} for row in rows]


def delete_scan(scan_id: str) -> bool:
    with get_connection() as connection:
        cursor = connection.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return cursor.rowcount > 0


def clear_scans() -> None:
    with get_connection() as connection:
        connection.execute("DELETE FROM scans")
