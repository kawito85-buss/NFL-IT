"""Rétention de l'historique local du Harvester (H-14).

À la fin de chaque collecte, les données plus anciennes que SEAHAWKS_RETENTION_DAYS
(30 jours par défaut, 1 à 365) sont supprimées :

  - reports/report_*.json   historique des rapports
  - reports/rejected/*.json rapports refusés (gardés le même temps pour analyse)
  - base SQLite             lignes de collections ; leurs hôtes et ports partent avec
                            elles (ON DELETE CASCADE, H-17)

Règle absolue : un rapport PAS ENCORE LIVRÉ au centre n'est jamais supprimé.
  - rien n'est jamais supprimé dans reports/outbox/ ;
  - un fichier d'historique dont une copie est encore dans outbox/ est gardé ;
  - une ligne de la base à l'état « en_attente » est gardée.
Une mesure que le Nester n'a pas reçue ne peut donc pas disparaître, même après une
longue coupure (la file reste petite : environ 1,7 Ko par rapport).

latest.json n'est jamais supprimé (dernière mesure toujours consultable).
L'âge d'un rapport se lit dans son nom (report_<sonde>_AAAAMMJJTHHMMSSZ.json) ; à défaut,
dans la date de modification du fichier.

Une erreur de rétention est journalisée (retention_error) et n'arrête jamais la collecte.
"""

from __future__ import annotations

import logging
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from config import Config
from database import connect
from log import log_event

STAMP = re.compile(r"_(\d{8}T\d{6}Z)\.json$")


def report_time(path: Path) -> datetime:
    """Horodatage du rapport : celui du nom de fichier, sinon la date de modification."""
    match = STAMP.search(path.name)
    if match:
        try:
            return datetime.strptime(match.group(1), "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)


def _purge_files(directory: Path, cutoff: datetime, keep: set[str]) -> int:
    removed = 0
    for path in directory.glob("report_*.json"):
        if path.name in keep or not path.is_file():
            continue
        if report_time(path) < cutoff:
            path.unlink()
            removed += 1
    return removed


def _purge_database(path: Path, cutoff: datetime) -> int:
    if not path.is_file():
        return 0
    connection = connect(path)
    try:
        with connection:
            cursor = connection.execute(
                "DELETE FROM collections WHERE generated_at < ? AND send_status <> 'en_attente'",
                (cutoff.strftime("%Y-%m-%dT%H:%M:%SZ"),),
            )
        return cursor.rowcount
    finally:
        connection.close()


def apply_retention(config: Config, now: datetime | None = None) -> dict:
    """Supprime ce qui dépasse la durée de conservation. Ne lève jamais d'exception."""
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=config.retention_days)
    result = {"days": config.retention_days, "files": 0, "rejected": 0, "rows": 0, "status": "ok"}
    try:
        pending = {path.name for path in config.outbox_dir.glob("report_*.json")}
        result["files"] = _purge_files(config.reports_dir, cutoff, keep=pending)
        if config.rejected_dir.is_dir():
            result["rejected"] = _purge_files(config.rejected_dir, cutoff, keep=set())
        result["rows"] = _purge_database(config.database_path, cutoff)
    except (OSError, sqlite3.Error) as error:
        result["status"] = "error"
        log_event(logging.ERROR, "retention_error", "Rétention de l'historique non appliquée",
                  error=str(error)[:300], **{k: result[k] for k in ("files", "rejected", "rows")})
        return result
    if result["files"] or result["rejected"] or result["rows"]:
        log_event(logging.INFO, "retention_done", "Historique ancien supprimé",
                  days=result["days"], files=result["files"], rejected=result["rejected"],
                  rows=result["rows"])
    return result
