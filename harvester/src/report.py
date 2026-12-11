"""Production du rapport JSON complet de la sonde (H-07).

Point d'entrée d'une collecte : découverte des hôtes (H-04), mesure de la
latence WAN (H-06), puis assemblage d'un rapport conforme au contrat
d'échange v1.0 (contrat/CONTRAT_ECHANGE.md et contrat/report.schema.json).

Écritures (contrat, section 6), toutes atomiques et en mode 640 :
  reports/report_<probe_id>_<AAAAMMJJ>T<HHMMSS>Z.json   historique
  reports/outbox/<même nom>                            en attente d'envoi (H-11)
  reports/latest.json                                  dernier résultat (H-10)
Après l'écriture, la file outbox/ est envoyée au Nester (H-11, sender.py) ;
si le Nester est injoignable, les rapports y restent (mode déconnecté).
Chaque étape est journalisée en JSON dans logs/harvester.log (H-09, log.py).
Un rapport conforme est aussi enregistré dans la base SQLite locale
data/harvester.sqlite3 (H-17, database.py) ; une erreur de la base est journalisée
(database_error) mais n'empêche ni l'écriture des fichiers ni l'envoi.
En fin de collecte, le tableau de bord local www/index.html et www/status.json est
régénéré (H-10, dashboard.py), après la purge de l'historique ancien (H-14,
retention.py) ; une erreur de l'un ou l'autre est journalisée sans arrêter la collecte.
Les collectes périodiques sont lancées par le minuteur systemd seahawks-harvester.timer.
Un rapport non conforme au schéma n'est jamais envoyé : il est rangé dans
reports/rejected/ pour analyse, et latest.json n'est pas remplacé.

Lancement sur la sonde :
    sudo -u seahawks -H /opt/seahawks/app/.venv/bin/python …/harvester/src/report.py
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import re
import socket
import sqlite3
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from config import Config, ConfigError, load_config
from dashboard import write_dashboard
from retention import apply_retention
from database import DatabaseError, open_database, record_report
from discovery import DiscoveryResult, discover_hosts
from latency import LatencyResult, measure_latency
from log import log_event, setup_logging
from sender import send_pending

SCHEMA_VERSION = "1.0"

# Emplacements relatifs au dépôt : harvester/src/report.py
HARVESTER_DIR = Path(__file__).resolve().parents[1]
VERSION_FILE = HARVESTER_DIR / "VERSION"
SCHEMA_FILE = HARVESTER_DIR.parent / "contrat" / "report.schema.json"

MAX_REPORT_BYTES = 1_000_000          # contrat, section 2.1 : 1 Mo au maximum
VERSION_PATTERN = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
FILE_MODE = 0o640                     # seahawks lit/écrit, groupe lit, autres rien


class ReportError(Exception):
    """Impossible de produire un rapport (fichier VERSION, schéma ou écriture)."""


# ----------------------------------------------------------------------
# Bloc « probe » : identité de la sonde
# ----------------------------------------------------------------------

def read_version(path: Path = VERSION_FILE) -> str:
    """Version X.Y.Z : premier mot du fichier VERSION (H-08).

    Format du fichier : « X.Y.Z AAAA-MM-JJTHH:MMZ », par exemple « 0.2.0 2026-12-08T14:40Z ».
    Seul le numéro va dans le rapport (probe.version) : le schéma du contrat n'accepte
    que X.Y.Z, sans suffixe ni date. Un numéro invalide bloque la collecte ; une date
    absente ou mal formée est seulement signalée dans le journal (exigence du sujet :
    identifiant + date/heure).
    """
    try:
        words = path.read_text(encoding="utf-8").split()
    except OSError as error:
        raise ReportError(f"Fichier VERSION illisible : {path} ({error})") from None
    if not words or not VERSION_PATTERN.fullmatch(words[0]):
        raise ReportError(f"{path} doit commencer par une version X.Y.Z (ex. 0.2.0)")

    date = words[1] if len(words) > 1 else ""
    try:
        datetime.fromisoformat(date.replace("Z", "+00:00"))
    except ValueError:
        log_event(logging.WARNING, "version_date_invalid",
                  "Date absente ou mal formée dans le fichier VERSION",
                  version=words[0], date=date or None)
    return words[0]


def _source_ip_towards(host: str) -> str | None:
    """Adresse IPv4 locale que le système utiliserait pour joindre host.
    Socket UDP « connecté » : aucun paquet n'est envoyé."""
    try:
        target = socket.getaddrinfo(host, 9, socket.AF_INET, socket.SOCK_DGRAM)[0][4][0]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect((target, 9))
            address = sock.getsockname()[0]
    except OSError:
        return None
    return None if address.startswith("127.") or address == "0.0.0.0" else address


def probe_ip(config: Config) -> str:
    """IP de la sonde sur le LAN : via la cible de latence, sinon via le réseau scanné."""
    fallback = str(next(ipaddress.IPv4Network(config.scan_network).hosts(), ""))
    for host in (config.latency_target, fallback):
        if host and (address := _source_ip_towards(host)):
            return address
    raise ReportError("Adresse IP de la sonde introuvable (aucune route réseau)")


# ----------------------------------------------------------------------
# Assemblage, validation, écriture
# ----------------------------------------------------------------------

def _utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def build_report(config: Config, scan: DiscoveryResult, latency: LatencyResult,
                 version: str, ip: str, generated_at: datetime) -> dict:
    """Rapport complet, dans l'ordre des champs du contrat (section 2.3)."""
    return {
        "schema_version": SCHEMA_VERSION,
        "report_id": str(uuid.uuid4()),
        "generated_at": generated_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "probe": {
            "probe_id": config.probe_id,
            "hostname": socket.gethostname(),
            "ip": ip,
            "version": version,
        },
        "scan": scan.to_contract(),
        "wan_latency": latency.to_contract(),
    }


def report_filename(probe_id: str, generated_at: datetime) -> str:
    """Nommage du contrat (section 2.2) : report_<probe_id>_<AAAAMMJJ>T<HHMMSS>Z.json"""
    return f"report_{probe_id}_{generated_at.strftime('%Y%m%dT%H%M%SZ')}.json"


def serialize(report: dict) -> bytes:
    """Octets exacts du fichier : JSON UTF-8 indenté (lisible par un technicien N1)."""
    return (json.dumps(report, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def validation_errors(report: dict, data: bytes) -> list[str]:
    """Erreurs de conformité au contrat (liste vide si le rapport est conforme)."""
    try:
        schema = json.loads(SCHEMA_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ReportError(f"Schéma du contrat illisible : {SCHEMA_FILE} ({error})") from None

    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = [f"{'/'.join(map(str, e.absolute_path)) or '(racine)'} : {e.message}"
              for e in validator.iter_errors(report)]
    if report["scan"]["hosts_found"] != len(report["scan"]["hosts"]):
        errors.append("scan : hosts_found différent du nombre d'éléments de hosts")
    if len(data) > MAX_REPORT_BYTES:
        errors.append(f"taille {len(data)} octets : maximum {MAX_REPORT_BYTES}")
    return errors


def write_atomic(path: Path, data: bytes) -> None:
    """Écrit dans un fichier temporaire du même dossier, puis le renomme :
    un plantage ne laisse jamais de fichier à moitié écrit."""
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=".tmp_")
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, FILE_MODE)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def save_to_database(config: Config, report: dict, name: str, sha256: str) -> str:
    """Enregistre le rapport validé dans la base SQLite (H-17).

    Renvoie "ok", "duplicate" (déjà en base) ou "error". Ne lève jamais d'exception :
    les fichiers JSON sont déjà écrits, la collecte et l'envoi continuent (continuité
    de service). La base est créée à la première collecte ; à chaque ouverture, les
    rapports de l'historique qui y manquent sont ajoutés (dont celui-ci)."""
    try:
        connection, created, imported = open_database(config.database_path,
                                                      config.reports_dir, validation_errors)
        try:
            if created:
                log_event(logging.INFO, "database_created", "Base SQLite créée",
                          path=str(config.database_path), imported=imported)
            elif imported > 1:   # 1 = la collecte en cours, cas normal
                log_event(logging.WARNING, "database_resynced",
                          "Rapports manquants ajoutés à la base SQLite", imported=imported - 1)
            stored = record_report(connection, report, name, sha256)
        finally:
            connection.close()
    except (sqlite3.Error, DatabaseError, ReportError, OSError) as error:
        log_event(logging.ERROR, "database_error",
                  "Rapport non enregistré dans la base SQLite (fichiers JSON écrits)",
                  file=name, report_id=report["report_id"], error=str(error)[:300])
        return "error"
    # La collecte en cours, déjà écrite dans reports/, arrive normalement par l'import.
    return "ok" if stored or imported > 0 else "duplicate"


def collect(config: Config) -> dict:
    """Une collecte complète. Renvoie un résumé : statut, fichier, empreinte, erreurs."""
    version = read_version()
    log_event(logging.INFO, "collection_started", "Début de la collecte", version=version)
    scan = discover_hosts(config)
    log_event(logging.INFO if scan.status == "success" else logging.WARNING, "scan_finished",
              f"Découverte {scan.status} sur {scan.network}",
              status=scan.status, network=scan.network, hosts_found=len(scan.hosts),
              open_ports=sum(len(host["open_ports"]) for host in scan.hosts),
              duration_s=scan.duration_s, error=scan.error)

    latency = measure_latency(config)
    log_event(logging.INFO if latency.avg_ms is not None else logging.WARNING, "latency_measured",
              f"Latence vers {latency.target}",
              target=latency.target, avg_ms=latency.avg_ms, loss_pct=latency.loss_pct,
              error=latency.error)
    generated_at = _utc_now()            # date de fin de la collecte (contrat)

    report = build_report(config, scan, latency, version, probe_ip(config), generated_at)
    data = serialize(report)
    name = report_filename(config.probe_id, generated_at)
    sha256 = hashlib.sha256(data).hexdigest()   # transmis à côté du rapport (H-11)

    errors = validation_errors(report, data)
    if errors:
        write_atomic(config.rejected_dir / name, data)
        log_event(logging.ERROR, "report_rejected", "Rapport non conforme au contrat, rangé dans rejected/",
                  file=name, report_id=report["report_id"], sha256=sha256, errors=errors)
        return {"status": "rejected", "file": str(config.rejected_dir / name),
                "sha256": sha256, "errors": errors}

    write_atomic(config.reports_dir / name, data)            # historique
    write_atomic(config.outbox_dir / name, data)             # file d'envoi
    write_atomic(config.reports_dir / "latest.json", data)   # dernier résultat
    log_event(logging.INFO, "report_written", "Rapport écrit (historique, outbox/, latest.json)",
              file=name, report_id=report["report_id"], sha256=sha256, size_bytes=len(data))
    database = save_to_database(config, report, name, sha256)
    return {"status": "ok", "file": str(config.reports_dir / name), "sha256": sha256,
            "database": database,
            "scan_status": scan.status, "hosts_found": len(scan.hosts),
            "avg_ms": latency.avg_ms, "scan_error": scan.error,
            "latency_error": latency.error}


if __name__ == "__main__":
    os.umask(0o027)   # tout fichier créé par la collecte : au plus 750 / 640

    try:
        configuration = load_config()
    except ConfigError as error:
        setup_logging(None, "inconnu")     # configuration illisible : emplacement par défaut
        log_event(logging.ERROR, "config_invalid", "Configuration invalide", error=str(error))
        print(f"Configuration invalide : {error}", file=sys.stderr)
        sys.exit(1)

    setup_logging(configuration.logs_dir, configuration.probe_id,
                  secrets=(configuration.nester_token,))
    started = time.monotonic()

    try:
        summary = collect(configuration)
    except (ReportError, OSError) as error:
        log_event(logging.ERROR, "collection_failed", "Échec de la production du rapport",
                  error=str(error))
        print(f"Échec de la production du rapport : {error}", file=sys.stderr)
        sys.exit(4)

    # Envoi de la file d'attente (H-11). Un Nester injoignable n'est pas une erreur :
    # la sonde fonctionne en mode déconnecté et renverra à la collecte suivante.
    try:
        sending = send_pending(configuration)
    except OSError as error:
        log_event(logging.ERROR, "send_failed", "Échec de l'accès à la file d'envoi", error=str(error))
        print(f"Échec de l'accès à la file d'envoi : {error}", file=sys.stderr)
        sys.exit(4)
    summary["sending"] = sending.to_summary()
    # Rétention (H-14), après l'envoi : un rapport livré à l'instant peut être purgé s'il est ancien.
    summary["retention"] = apply_retention(configuration)["status"]
    # Tableau de bord local (H-10), en dernier : il affiche l'état de la file et de l'historique à jour.
    summary["dashboard"] = write_dashboard(configuration)
    log_event(logging.INFO, "collection_finished", "Fin de la collecte",
              status=summary["status"], duration_s=round(time.monotonic() - started, 2),
              **{f"sending_{key}": value for key, value in summary["sending"].items()})

    print(json.dumps(summary, indent=2, ensure_ascii=False))
    if summary["status"] != "ok":
        sys.exit(3)
    sys.exit(5 if sending.needs_action else 0)
