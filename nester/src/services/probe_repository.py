import sqlite3
from pathlib import Path
from typing import Any


def list_probes(database_path: Path, configured_probe_ids: list[str]) -> list[dict[str, Any]]:
    if not configured_probe_ids:
        return []

    placeholders = ",".join("?" for _ in configured_probe_ids)
    connection = sqlite3.connect(str(database_path), timeout=10)
    connection.row_factory = sqlite3.Row
    try:
        rows = connection.execute(
            f"""
            SELECT probe_id, last_contact, hostname, ip, version, scan_status, last_scan_at
            FROM probes
            WHERE probe_id IN ({placeholders})
            """,
            configured_probe_ids,
        ).fetchall()
    finally:
        connection.close()

    known_probes = {row["probe_id"]: dict(row) for row in rows}
    return [
        {
            "probe_id": probe_id,
            "last_contact": known_probes.get(probe_id, {}).get("last_contact"),
            "hostname": known_probes.get(probe_id, {}).get("hostname"),
            "ip": known_probes.get(probe_id, {}).get("ip"),
            "version": known_probes.get(probe_id, {}).get("version"),
            "scan_status": known_probes.get(probe_id, {}).get("scan_status"),
            "last_scan_at": known_probes.get(probe_id, {}).get("last_scan_at"),
        }
        for probe_id in sorted(configured_probe_ids)
    ]
