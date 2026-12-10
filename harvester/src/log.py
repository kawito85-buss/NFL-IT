"""Journalisation structurée du Harvester (H-09).

Une ligne JSON par événement, dans /opt/seahawks/logs/harvester.log :

    {"time": "2026-12-08T12:05:03Z", "level": "INFO", "event": "scan_finished",
     "probe_id": "harvester-sea-01", "message": "…", "hosts_found": 3, …}

Champs toujours présents : time (UTC), level, event (nom fixe), probe_id, message.
Champs ajoutés selon l'événement : report_id, sha256, status, reason…
Les mêmes noms sont proposés au Nester (N-10) : un report_id se suit de bout en bout.

Rotation par taille : 1 Mo par fichier, 5 anciens fichiers gardés (6 Mo au maximum).
Bibliothèque standard uniquement (logging) : aucune dépendance ajoutée.

Jamais journalisés : le token, le contenu du .env, le contenu des rapports.
Par sécurité, toute valeur secrète transmise à setup_logging est en plus masquée
si elle apparaissait par erreur dans un message.

Si le fichier ne peut pas être ouvert, les journaux partent sur la sortie d'erreur :
un problème de journal n'arrête jamais la collecte.
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path

LOGGER_NAME = "seahawks"
LOG_FILE_NAME = "harvester.log"
MAX_BYTES = 1_000_000
BACKUP_COUNT = 5
DEFAULT_LOGS_DIR = Path("/opt/seahawks/logs")   # utilisé si la configuration est illisible
MASK = "***"


class JsonFormatter(logging.Formatter):
    """Formate chaque enregistrement en une ligne JSON."""

    def __init__(self, probe_id: str, secrets: tuple[str, ...] = ()):
        super().__init__()
        self.probe_id = probe_id
        self.secrets = tuple(secret for secret in secrets if secret)

    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "time": datetime.fromtimestamp(record.created, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "level": record.levelname,
            "event": getattr(record, "event", "message"),
            "probe_id": self.probe_id,
            "message": record.getMessage(),
        }
        for key, value in getattr(record, "fields", {}).items():
            entry.setdefault(key, value)   # les champs de base ne sont jamais écrasés
        if record.exc_info:
            entry["exception"] = self.formatException(record.exc_info)[-1000:]

        line = json.dumps(entry, ensure_ascii=False, default=str)
        for secret in self.secrets:        # filet de sécurité : jamais de secret en clair
            line = line.replace(secret, MASK)
        return line


def setup_logging(logs_dir: Path | None, probe_id: str,
                  secrets: tuple[str, ...] = ()) -> logging.Logger:
    """Prépare le journal du Harvester et le renvoie. Ne lève pas d'exception."""
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()

    path = Path(logs_dir or DEFAULT_LOGS_DIR) / LOG_FILE_NAME
    problem = None
    try:
        handler = RotatingFileHandler(path, maxBytes=MAX_BYTES, backupCount=BACKUP_COUNT,
                                      encoding="utf-8")
    except OSError as error:
        handler = logging.StreamHandler(sys.stderr)
        problem = error
    handler.setFormatter(JsonFormatter(probe_id, secrets))
    logger.addHandler(handler)

    if problem:
        log_event(logging.WARNING, "log_file_unavailable",
                  "Fichier de journal inaccessible : journaux sur la sortie d'erreur",
                  path=str(path), error=str(problem))
    return logger


def log_event(level: int, event: str, message: str, **fields) -> None:
    """Écrit un événement. Exemple : log_event(logging.INFO, "scan_finished", "…", hosts_found=3)."""
    logging.getLogger(LOGGER_NAME).log(level, message, extra={"event": event, "fields": fields})
