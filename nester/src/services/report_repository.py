import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path


def initialize_database(database_path: Path) -> None:
    database_path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(database_path))
    try:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS reports (
                report_id TEXT PRIMARY KEY,
                probe_id TEXT NOT NULL,
                received_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS probes (
                probe_id TEXT PRIMARY KEY,
                last_contact TEXT NOT NULL
            )
            """
        )
        connection.commit()
    finally:
        connection.close()


def store_report(
    database_path: Path,
    reports_directory: Path,
    report_id: str,
    probe_id: str,
    raw_report: bytes,
) -> bool:
    reports_directory.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(database_path), timeout=10)
    temporary_path = reports_directory / f".{report_id}.{uuid.uuid4().hex}.tmp"
    report_path = reports_directory / f"{report_id}.json"

    try:
        connection.execute("BEGIN IMMEDIATE")
        existing = connection.execute(
            "SELECT 1 FROM reports WHERE report_id = ?", (report_id,)
        ).fetchone()
        if existing is not None:
            connection.rollback()
            return False

        with temporary_path.open("xb") as report_file:
            report_file.write(raw_report)
            report_file.flush()
            os.fsync(report_file.fileno())
        os.replace(temporary_path, report_path)

        received_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        connection.execute(
            "INSERT INTO reports (report_id, probe_id, received_at) VALUES (?, ?, ?)",
            (report_id, probe_id, received_at),
        )
        connection.execute(
            """
            INSERT INTO probes (probe_id, last_contact) VALUES (?, ?)
            ON CONFLICT(probe_id) DO UPDATE SET last_contact = excluded.last_contact
            """,
            (probe_id, received_at),
        )
        connection.commit()
        return True
    except (OSError, sqlite3.Error):
        connection.rollback()
        if temporary_path.exists():
            temporary_path.unlink()
        raise
    finally:
        connection.close()
