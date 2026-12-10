"""Envoi des rapports en attente au Nester (H-11).

Vide la file reports/outbox/ en envoyant chaque rapport, du plus ancien au plus
récent, par POST HTTPS (contrat d'échange, sections 3, 5 et 6) :

    POST <SEAHAWKS_NESTER_URL>
    Authorization: Bearer <SEAHAWKS_NESTER_TOKEN>
    Content-Type: application/json
    X-Report-SHA256: <empreinte SHA-256 des octets envoyés>

Réponse du Nester et action de la sonde :
    201, 409            livré : retiré de outbox/ (l'historique reports/ le garde)
    400, 413            refusé pour son contenu : déplacé dans rejected/, on continue
    401, 403            token ou identité refusés : ARRÊT, tout reste dans outbox/
    autre réponse       (redirection, 404, 405…) : ARRÊT, tout reste dans outbox/
    5xx, délai, réseau  Nester indisponible : ARRÊT, renvoi à la collecte suivante

Sur 401/403, le contrat v1.0 prévoyait rejected/ : une erreur de token touche
TOUS les rapports, qui seraient perdus pour l'envoi. On s'arrête et on garde la
file, qui repart dès que le token est corrigé (proposition de révision du contrat).

L'état de chaque rapport (envoye, doublon, refuse) est aussi reporté dans la base
SQLite locale (H-17) ; une erreur de la base est journalisée sans arrêter l'envoi.

Sécurité : TLS toujours vérifié (SEAHAWKS_CA_BUNDLE, sinon autorités du système),
nom du serveur contrôlé, redirections refusées (le token ne part jamais vers un
autre serveur), token jamais affiché ni journalisé.

Test manuel :
    SEAHAWKS_ENV_FILE=~/test.env python3 sender.py
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sqlite3
import ssl
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from config import Config, ConfigError, load_config
from database import DUPLICATE, REFUSED, SENT, connect, set_send_status
from log import log_event, setup_logging

# Délai d'attente d'une réponse du Nester, en secondes (contrat, section 3.1).
REQUEST_TIMEOUT_S = 10
# Taille maximale lue dans une réponse du Nester (ses réponses font quelques octets).
MAX_RESPONSE_BYTES = 4096

DELIVERED = (201, 409)
REJECTED = (400, 413)
AUTH_REFUSED = (401, 403)


@dataclass
class SendResult:
    """Bilan d'un passage sur la file d'attente."""

    delivered: list[str] = field(default_factory=list)   # 201
    duplicates: list[str] = field(default_factory=list)  # 409 (déjà reçu : livré)
    rejected: list[str] = field(default_factory=list)    # 400, 413 → rejected/
    remaining: int = 0                                    # encore dans outbox/
    stopped: str | None = None                            # cause de l'arrêt, sinon None
    needs_action: bool = False                            # True : un humain doit intervenir

    def to_summary(self) -> dict:
        return {
            "delivered": len(self.delivered),
            "duplicates": len(self.duplicates),
            "rejected": len(self.rejected),
            "remaining": self.remaining,
            "stopped": self.stopped,
        }


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse toute redirection : le token ne doit jamais partir vers une autre adresse."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None   # urllib lève alors HTTPError avec le code 3xx reçu


def _tls_context(config: Config) -> ssl.SSLContext:
    """Contexte TLS vérifié : certificat obligatoire, nom du serveur contrôlé, TLS 1.2 minimum."""
    cafile = str(config.ca_bundle) if config.ca_bundle else None
    context = ssl.create_default_context(cafile=cafile)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _build_opener(config: Config) -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=_tls_context(config)),
        _NoRedirect(),
    )


def _post(opener, config: Config, data: bytes) -> int:
    """Envoie un rapport et renvoie le code HTTP. Lève URLError/OSError si le Nester est injoignable."""
    request = urllib.request.Request(
        config.nester_url,
        data=data,
        method="POST",
        headers={
            "Authorization": f"Bearer {config.nester_token}",
            "Content-Type": "application/json",
            "X-Report-SHA256": hashlib.sha256(data).hexdigest(),
        },
    )
    try:
        with opener.open(request, timeout=REQUEST_TIMEOUT_S) as response:
            response.read(MAX_RESPONSE_BYTES)
            return response.status
    except urllib.error.HTTPError as error:   # réponse HTTP reçue, mais pas 2xx
        error.read(MAX_RESPONSE_BYTES)
        error.close()
        return error.code


def _describe_network_error(error: BaseException) -> str:
    reason = getattr(error, "reason", error)
    if isinstance(reason, ssl.SSLCertVerificationError):
        return ("Certificat du Nester non vérifié : vérifier SEAHAWKS_CA_BUNDLE "
                f"et le nom ou l'IP de SEAHAWKS_NESTER_URL ({reason.verify_message})")
    if isinstance(reason, TimeoutError) or "timed out" in str(reason):
        return f"Nester injoignable : délai de {REQUEST_TIMEOUT_S} s dépassé"
    return f"Nester injoignable : {reason}"[:300]


def _record_status(config: Config, name: str, status: str) -> None:
    """Reporte l'état d'envoi dans la base SQLite (H-17), sans jamais bloquer l'envoi.

    La base n'est pas créée ici (c'est le rôle de report.py) : si elle n'existe pas
    encore, il n'y a rien à mettre à jour."""
    if not config.database_path.is_file():
        return
    try:
        connection = connect(config.database_path)
        try:
            set_send_status(connection, name, status)
        finally:
            connection.close()
    except sqlite3.Error as error:
        log_event(logging.ERROR, "database_error",
                  "État d'envoi non enregistré dans la base SQLite",
                  file=name, send_status=status, error=str(error)[:300])


def pending_reports(config: Config) -> list[Path]:
    """Rapports en attente, du plus ancien au plus récent.
    Le nom report_<probe_id>_<AAAAMMJJ>T<HHMMSS>Z.json se trie dans l'ordre chronologique."""
    return sorted(path for path in config.outbox_dir.glob("report_*.json") if path.is_file())


def _stop(result: SendResult, reason: str, remaining: int, needs_action: bool,
          **fields) -> SendResult:
    """Arrête l'envoi : la file reste dans outbox/. ERROR si un humain doit intervenir."""
    result.stopped = reason
    result.needs_action = needs_action
    result.remaining = remaining
    log_event(logging.ERROR if needs_action else logging.WARNING, "send_stopped", reason,
              remaining=remaining, needs_action=needs_action, **fields)
    return result


def send_pending(config: Config, opener=None) -> SendResult:
    """Envoie les rapports de outbox/. Ne lève pas d'exception réseau : la cause d'un
    arrêt est dans result.stopped. Les erreurs d'accès aux fichiers locaux remontent."""
    result = SendResult()
    queue = pending_reports(config)
    opener = opener or _build_opener(config)

    for index, path in enumerate(queue):
        data = path.read_bytes()
        try:
            status = _post(opener, config, data)
        except (urllib.error.URLError, OSError) as error:
            # Un certificat refusé ne se répare pas tout seul : configuration à
            # corriger, ou tentative d'usurpation du Nester. Un humain doit regarder.
            certificate = isinstance(getattr(error, "reason", error), ssl.SSLError)
            return _stop(result, _describe_network_error(error), len(queue) - index,
                         certificate, file=path.name)

        remaining = len(queue) - index
        if status in DELIVERED:
            path.unlink()
            _record_status(config, path.name, SENT if status == 201 else DUPLICATE)
            if status == 201:
                result.delivered.append(path.name)
                log_event(logging.INFO, "report_sent", "Rapport accepté par le Nester",
                          file=path.name, status=status)
            else:
                result.duplicates.append(path.name)
                log_event(logging.INFO, "report_duplicate", "Rapport déjà reçu par le Nester",
                          file=path.name, status=status)
        elif status in REJECTED:
            os.replace(path, config.rejected_dir / path.name)
            _record_status(config, path.name, REFUSED)
            result.rejected.append(path.name)
            log_event(logging.WARNING, "report_refused",
                      "Rapport refusé par le Nester, rangé dans rejected/",
                      file=path.name, status=status)
        elif status in AUTH_REFUSED:
            return _stop(result, f"Nester : {status} — token ou identité de la sonde refusés "
                         "(vérifier SEAHAWKS_NESTER_TOKEN et SEAHAWKS_PROBE_ID)",
                         remaining, True, file=path.name, status=status)
        elif 500 <= status < 600:
            return _stop(result, f"Nester indisponible : {status}, renvoi à la collecte suivante",
                         remaining, False, file=path.name, status=status)
        else:   # redirection, 404, 405… : adresse ou configuration à vérifier
            return _stop(result, f"Réponse inattendue du Nester : {status} "
                         "(vérifier SEAHAWKS_NESTER_URL)",
                         remaining, True, file=path.name, status=status)

    return result


if __name__ == "__main__":
    os.umask(0o027)
    try:
        configuration = load_config()
    except ConfigError as error:
        print(f"Configuration invalide : {error}", file=sys.stderr)
        sys.exit(1)

    setup_logging(configuration.logs_dir, configuration.probe_id,
                  secrets=(configuration.nester_token,))
    outcome = send_pending(configuration)
    print(json.dumps(outcome.to_summary(), indent=2, ensure_ascii=False))
    sys.exit(5 if outcome.needs_action else 0)
