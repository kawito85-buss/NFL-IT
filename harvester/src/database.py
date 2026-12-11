"""Base de données SQLite locale du Harvester (H-17).

Chaque collecte conforme au contrat est enregistrée dans
/opt/seahawks/data/harvester.sqlite3, EN PLUS des fichiers JSON :

  - le fichier JSON reste le format d'ÉCHANGE avec le Nester (contrat v1.1,
    sections 3.2 et 6 : rapport conservé localement, latest.json toujours à jour) ;
  - la base est le stockage de CONSULTATION locale : tableau de bord (H-10),
    historique, requêtes SQL (latence sur 24 h, hôtes ayant un port ouvert…).

Le contrat d'échange n'est pas modifié : la base est interne à la sonde.

Schéma (3 tables, une ligne = une donnée du rapport, rien d'inventé) :

  collections   une collecte : tous les champs du rapport, plus le nom du fichier
                JSON, son empreinte SHA-256 et l'état de l'envoi au Nester
  hosts         un hôte découvert lors d'une collecte          (report_id, ip)
  open_ports    un port TCP ouvert sur un hôte d'une collecte  (report_id, ip, port)

Règles de sécurité et de robustesse :
  - requêtes paramétrées (?) uniquement : un nom d'hôte renvoyé par le DNS du
    réseau scanné ne peut pas injecter de SQL ;
  - une transaction par collecte : tout est enregistré, ou rien ;
  - clés étrangères activées (désactivées par défaut dans SQLite) et contraintes
    CHECK reprises du schéma JSON du contrat ; tables STRICT (types contrôlés) ;
  - seuls les rapports validés par le schéma entrent dans la base ;
  - rattrapage automatique : à chaque ouverture, les rapports de l'historique
    absents de la base (création, ou panne de la base lors d'une collecte) y
    sont ajoutés ;
  - fichier en 640 dans un dossier 750, propriétaire seahawks (moindre privilège) ;
  - journal SQLite classique (pas de mode WAL) : un lecteur en lecture seule
    n'a besoin d'aucun droit d'écriture ;
  - une erreur de la base n'arrête jamais la collecte ni l'envoi (report.py et
    sender.py journalisent l'événement database_error et continuent).

Bibliothèque standard uniquement (sqlite3) : aucune dépendance ajoutée.

Consultation manuelle sur la sonde (lecture seule) :
    sudo -u seahawks -H /opt/seahawks/app/.venv/bin/python …/harvester/src/database.py
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

DB_FILE_NAME = "harvester.sqlite3"
DEFAULT_DB_PATH = Path("/opt/seahawks/data") / DB_FILE_NAME
SCHEMA_VERSION = 1          # PRAGMA user_version : version du schéma de la BASE (pas du rapport)
DIR_MODE = 0o750
FILE_MODE = 0o640
BUSY_TIMEOUT_S = 10         # attente si un lecteur tient la base au même moment

# États de l'envoi au Nester (contrat, section 5)
PENDING = "en_attente"      # écrit dans outbox/, pas encore livré
SENT = "envoye"             # 201
DUPLICATE = "doublon"       # 409 : déjà reçu, considéré comme livré
REFUSED = "refuse"          # 400, 413 : rangé dans rejected/
UNKNOWN = "inconnu"         # rapport importé dont on ne connaît plus l'issue de l'envoi

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS collections (
    report_id        TEXT PRIMARY KEY,
    schema_version   TEXT NOT NULL,
    generated_at     TEXT NOT NULL,
    probe_id         TEXT NOT NULL,
    hostname         TEXT NOT NULL,
    ip               TEXT NOT NULL,
    version          TEXT NOT NULL,
    network          TEXT NOT NULL,
    scan_status      TEXT NOT NULL CHECK (scan_status IN ('success', 'partial', 'failed')),
    scan_started_at  TEXT NOT NULL,
    scan_duration_s  REAL NOT NULL CHECK (scan_duration_s >= 0),
    hosts_found      INTEGER NOT NULL CHECK (hosts_found >= 0),
    scan_error       TEXT,
    latency_target   TEXT NOT NULL,
    latency_samples  INTEGER NOT NULL CHECK (latency_samples >= 1),
    latency_avg_ms   REAL CHECK (latency_avg_ms >= 0),
    latency_min_ms   REAL CHECK (latency_min_ms >= 0),
    latency_max_ms   REAL CHECK (latency_max_ms >= 0),
    loss_pct         REAL NOT NULL CHECK (loss_pct BETWEEN 0 AND 100),
    report_file      TEXT NOT NULL UNIQUE,
    sha256           TEXT NOT NULL CHECK (length(sha256) = 64),
    send_status      TEXT NOT NULL DEFAULT 'en_attente'
                     CHECK (send_status IN ('en_attente', 'envoye', 'doublon', 'refuse', 'inconnu')),
    sent_at          TEXT
) STRICT;

CREATE INDEX IF NOT EXISTS idx_collections_generated_at ON collections (generated_at);

CREATE TABLE IF NOT EXISTS hosts (
    report_id  TEXT NOT NULL REFERENCES collections (report_id) ON DELETE CASCADE,
    ip         TEXT NOT NULL,
    hostname   TEXT,
    PRIMARY KEY (report_id, ip)
) STRICT;

CREATE TABLE IF NOT EXISTS open_ports (
    report_id  TEXT NOT NULL,
    ip         TEXT NOT NULL,
    port       INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    PRIMARY KEY (report_id, ip, port),
    FOREIGN KEY (report_id, ip) REFERENCES hosts (report_id, ip) ON DELETE CASCADE
) STRICT;
"""

# Fonction de validation fournie par report.py : (rapport, octets) -> liste d'erreurs.
# Passée en paramètre pour éviter une importation circulaire report ↔ database.
Validator = Callable[[dict, bytes], list[str]]


class DatabaseError(Exception):
    """Base illisible, verrouillée, ou d'une version de schéma inconnue."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ----------------------------------------------------------------------
# Connexion et création
# ----------------------------------------------------------------------

def connect(path: Path, readonly: bool = False) -> sqlite3.Connection:
    """Ouvre la base. En lecture seule (tableau de bord), elle n'est jamais créée ni modifiée."""
    if readonly:
        connection = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True,
                                     timeout=BUSY_TIMEOUT_S)
    else:
        connection = sqlite3.connect(str(path), timeout=BUSY_TIMEOUT_S)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def open_database(path: Path, reports_dir: Path | None = None,
                  validate: Validator | None = None) -> tuple[sqlite3.Connection, bool, int]:
    """Ouvre la base en écriture et la crée si besoin.

    Si reports_dir et validate sont fournis, les rapports de l'historique absents
    de la base y sont ajoutés (tout l'historique à la création, sinon ceux manqués
    pendant une panne de la base). Renvoie (connexion, base créée ?, nombre importé)."""
    created = not path.exists()
    if created:
        path.parent.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
        # Fichier créé vide en 640 AVANT que SQLite l'ouvre : aucun instant où il
        # serait lisible par d'autres comptes, quel que soit le umask.
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE))
        os.chmod(path, FILE_MODE)

    connection = connect(path)
    try:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise DatabaseError(f"Schéma de base v{version} plus récent que ce Harvester "
                                f"(v{SCHEMA_VERSION}) : mettre le Harvester à jour")
        connection.executescript(SCHEMA_SQL)
        connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        imported = 0
        if reports_dir is not None and validate is not None:
            imported = import_history(connection, reports_dir, validate)
        return connection, created, imported
    except BaseException:
        connection.close()
        raise


# ----------------------------------------------------------------------
# Écriture
# ----------------------------------------------------------------------

def record_report(connection: sqlite3.Connection, report: dict, report_file: str,
                  sha256: str, send_status: str = PENDING) -> bool:
    """Enregistre un rapport VALIDÉ en une seule transaction.

    Renvoie False si ce report_id est déjà en base (rien n'est modifié)."""
    probe, scan, latency = report["probe"], report["scan"], report["wan_latency"]
    with connection:   # BEGIN … COMMIT, ou ROLLBACK si une erreur survient
        cursor = connection.execute(
            """
            INSERT INTO collections (
                report_id, schema_version, generated_at,
                probe_id, hostname, ip, version,
                network, scan_status, scan_started_at, scan_duration_s, hosts_found, scan_error,
                latency_target, latency_samples, latency_avg_ms, latency_min_ms, latency_max_ms,
                loss_pct, report_file, sha256, send_status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (report_id) DO NOTHING
            """,
            (
                report["report_id"], report["schema_version"], report["generated_at"],
                probe["probe_id"], probe["hostname"], probe["ip"], probe["version"],
                scan["network"], scan["status"], scan["started_at"], scan["duration_s"],
                scan["hosts_found"], scan.get("error"),
                latency["target"], latency["samples"], latency["avg_ms"], latency["min_ms"],
                latency["max_ms"], latency["loss_pct"],
                report_file, sha256, send_status,
            ),
        )
        if cursor.rowcount == 0:
            return False
        connection.executemany(
            "INSERT INTO hosts (report_id, ip, hostname) VALUES (?, ?, ?)",
            [(report["report_id"], host["ip"], host["hostname"]) for host in scan["hosts"]],
        )
        connection.executemany(
            "INSERT INTO open_ports (report_id, ip, port) VALUES (?, ?, ?)",
            [(report["report_id"], host["ip"], port)
             for host in scan["hosts"] for port in host["open_ports"]],
        )
    return True


def set_send_status(connection: sqlite3.Connection, report_file: str, status: str) -> bool:
    """Met à jour l'état d'envoi d'un rapport, retrouvé par le nom de son fichier.

    sent_at = date de la réponse du Nester. Un 409 (doublon) ne remplace pas un 201 déjà
    enregistré : le rapport reste « envoye », avec sa date de première livraison.
    Renvoie False si rien n'a été modifié (rapport absent de la base, ou déjà envoyé)."""
    with connection:
        cursor = connection.execute(
            """
            UPDATE collections SET send_status = ?, sent_at = ?
            WHERE report_file = ? AND NOT (? = 'doublon' AND send_status = 'envoye')
            """,
            (status, _utc_now(), report_file, status),
        )
    return cursor.rowcount == 1


def import_history(connection: sqlite3.Connection, reports_dir: Path,
                   validate: Validator) -> int:
    """Ajoute les rapports de l'historique (reports/report_*.json) absents de la base.

    Seuls les NOMS sont comparés d'abord : un fichier déjà en base n'est pas relu.
    Chaque fichier manquant est revalidé contre le schéma du contrat ; un fichier
    illisible ou non conforme est ignoré. L'état d'envoi est déduit de l'emplacement :
    encore dans outbox/ → en_attente ; dans rejected/ → refuse ; sinon → inconnu
    (livré ou non : l'information n'a pas été enregistrée)."""
    known = {row[0] for row in connection.execute("SELECT report_file FROM collections")}
    imported = 0
    for path in sorted(reports_dir.glob("report_*.json")):
        if path.name in known:
            continue
        try:
            data = path.read_bytes()
            report = json.loads(data)
            if not isinstance(report, dict) or validate(report, data):
                continue
        except (OSError, ValueError, KeyError, TypeError):
            continue
        if (reports_dir / "outbox" / path.name).exists():
            status = PENDING
        elif (reports_dir / "rejected" / path.name).exists():
            status = REFUSED
        else:
            status = UNKNOWN
        if record_report(connection, report, path.name, hashlib.sha256(data).hexdigest(), status):
            imported += 1
    return imported


# ----------------------------------------------------------------------
# Lecture (tableau de bord H-10, contrôle manuel)
# ----------------------------------------------------------------------

def latest_collection(connection: sqlite3.Connection) -> sqlite3.Row | None:
    """Dernière collecte enregistrée (la plus récente par date de génération)."""
    return connection.execute(
        "SELECT * FROM collections ORDER BY generated_at DESC LIMIT 1"
    ).fetchone()


def summary(connection: sqlite3.Connection) -> dict:
    """Vue d'ensemble : nombre de lignes, états d'envoi, dernière collecte."""
    counts = {table: connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
              for table in ("collections", "hosts", "open_ports")}   # noms fixes, pas d'entrée utilisateur
    statuses = dict(connection.execute(
        "SELECT send_status, COUNT(*) FROM collections GROUP BY send_status ORDER BY send_status"
    ).fetchall())
    last = latest_collection(connection)
    return {
        "schema_version": connection.execute("PRAGMA user_version").fetchone()[0],
        "rows": counts,
        "send_status": statuses,
        "latest": None if last is None else {
            key: last[key] for key in ("generated_at", "hostname", "ip", "version", "scan_status",
                                       "hosts_found", "latency_avg_ms", "send_status", "report_file")
        },
    }


if __name__ == "__main__":
    database_path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_DB_PATH
    if not database_path.is_file():
        print(f"Base introuvable : {database_path}", file=sys.stderr)
        sys.exit(1)
    try:
        db = connect(database_path, readonly=True)
        try:
            print(json.dumps(summary(db), indent=2, ensure_ascii=False))
        finally:
            db.close()
    except sqlite3.Error as error:
        print(f"Base illisible : {error}", file=sys.stderr)
        sys.exit(1)
