"""Tableau de bord local du Harvester (H-10).

À la fin de chaque collecte, la sonde (compte seahawks) génère deux fichiers dans
/opt/seahawks/www/, le SEUL dossier lisible par les techniciens (groupe seahawks-view) :

  index.html    page autonome en français : les 5 indicateurs du sujet en tête,
                l'envoi au centre, les hôtes et leurs ports (zone de recherche),
                les 10 dernières collectes et la latence moyenne sur 24 h
  status.json   résumé lu par la commande seahawks-status (terminal)

Source des données : la base SQLite locale (H-17), ouverte en lecture seule ; si elle
est absente ou illisible, repli sur reports/latest.json (la dernière mesure reste
toujours consultable : exigence « autonomie locale » du sujet).

Sécurité de la page :
  - toute valeur est échappée (html.escape) : un nom d'hôte renvoyé par le DNS du
    réseau scanné ne peut pas injecter de code dans la page ;
  - politique CSP stricte : rien n'est chargé de l'extérieur, seuls le style et le
    petit script intégrés, identifiés par leur empreinte SHA-256, sont autorisés ;
  - ni le token ni l'URL du Nester ne sont écrits dans www/.

Le script intégré sert à trois choses : afficher l'âge des données et l'alerte
« données anciennes » (plus de 2 × l'intervalle de collecte, même règle que le Nester,
contrat section 7), filtrer le tableau des hôtes, et recharger la page toutes les 60 s,
sauf pendant une recherche (sinon le rechargement effacerait la saisie). Sans script,
la page reste lisible et se recharge par la balise <noscript>.

Une erreur de génération est journalisée (dashboard_error) et n'arrête jamais la collecte.
Le dossier www/ est créé au déploiement par root (2750, groupe seahawks-view) : la sonde
ne le crée pas elle-même, car elle ne peut pas lui donner ce groupe.

Génération manuelle sur la sonde :
    sudo -u seahawks -H /opt/seahawks/app/.venv/bin/python …/harvester/src/dashboard.py
"""

from __future__ import annotations

import base64
import hashlib
import html
import ipaddress
import json
import logging
import os
import sqlite3
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from config import Config, ConfigError, load_config
from database import connect
from log import log_event, setup_logging

FILE_MODE = 0o640           # seahawks écrit, le groupe seahawks-view lit, les autres rien
HISTORY_SIZE = 10
REFRESH_SECONDS = 60

SCAN_LABELS = {"success": "Réussi", "partial": "Partiel", "failed": "Échec"}
SEND_LABELS = {"en_attente": "En attente", "envoye": "Envoyé", "doublon": "Déjà reçu",
               "refuse": "Refusé", "inconnu": "Inconnu"}


class DashboardError(Exception):
    """Aucune source lisible, ou dossier www/ absent."""


# ----------------------------------------------------------------------
# Collecte des données à afficher
# ----------------------------------------------------------------------

def _utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _ip_key(address: str):
    try:
        return (0, ipaddress.ip_address(address))
    except ValueError:
        return (1, address)


def _pending_reports(config: Config) -> int:
    """Rapports pas encore livrés au centre : la file outbox/ fait foi."""
    try:
        return sum(1 for path in config.outbox_dir.glob("report_*.json") if path.is_file())
    except OSError:
        return 0


def _from_database(config: Config) -> dict | None:
    """Vue complète depuis la base SQLite, ouverte en lecture seule. None si vide."""
    connection = connect(config.database_path, readonly=True)
    try:
        last = connection.execute(
            "SELECT * FROM collections ORDER BY generated_at DESC LIMIT 1").fetchone()
        if last is None:
            return None
        ports: dict[str, list[int]] = {}
        for row in connection.execute(
                "SELECT ip, port FROM open_ports WHERE report_id = ? ORDER BY port", (last["report_id"],)):
            ports.setdefault(row["ip"], []).append(row["port"])
        hosts = [{"ip": row["ip"], "hostname": row["hostname"], "open_ports": ports.get(row["ip"], [])}
                 for row in connection.execute(
                     "SELECT ip, hostname FROM hosts WHERE report_id = ?", (last["report_id"],))]
        history = [dict(row) for row in connection.execute(
            """SELECT generated_at, scan_status, hosts_found, latency_avg_ms, loss_pct, send_status
               FROM collections ORDER BY generated_at DESC LIMIT ?""", (HISTORY_SIZE,))]
        since = _iso(_utc_now() - timedelta(hours=24))
        avg, count = connection.execute(
            """SELECT avg(latency_avg_ms), count(*) FROM collections
               WHERE generated_at >= ?""", (since,)).fetchone()
        delivered = connection.execute(
            "SELECT max(sent_at) FROM collections WHERE send_status IN ('envoye', 'doublon')"
        ).fetchone()[0]
    finally:
        connection.close()

    return {
        "probe": {key: last[key] for key in ("probe_id", "hostname", "ip", "version")},
        "collection": {
            "generated_at": last["generated_at"], "report_id": last["report_id"],
            "sha256": last["sha256"], "network": last["network"],
            "scan_status": last["scan_status"], "duration_s": last["scan_duration_s"],
            "hosts_found": last["hosts_found"], "scan_error": last["scan_error"],
            "latency": {"target": last["latency_target"], "samples": last["latency_samples"],
                        "avg_ms": last["latency_avg_ms"], "min_ms": last["latency_min_ms"],
                        "max_ms": last["latency_max_ms"], "loss_pct": last["loss_pct"]},
        },
        "hosts": hosts,
        "history": history,
        "latency_24h": {"avg_ms": avg, "collections": count},
        "last_delivery_at": delivered,
    }


def _from_latest_json(config: Config) -> dict | None:
    """Repli : la dernière mesure seule, depuis reports/latest.json."""
    path = config.reports_dir / "latest.json"
    if not path.is_file():
        return None
    data = path.read_bytes()
    report = json.loads(data)
    scan, latency = report["scan"], report["wan_latency"]
    return {
        "probe": {key: report["probe"][key] for key in ("probe_id", "hostname", "ip", "version")},
        "collection": {
            "generated_at": report["generated_at"], "report_id": report["report_id"],
            "sha256": hashlib.sha256(data).hexdigest(), "network": scan["network"],
            "scan_status": scan["status"], "duration_s": scan["duration_s"],
            "hosts_found": scan["hosts_found"], "scan_error": scan.get("error"),
            "latency": {key: latency[key] for key in
                        ("target", "samples", "avg_ms", "min_ms", "max_ms", "loss_pct")},
        },
        "hosts": [{"ip": h["ip"], "hostname": h["hostname"], "open_ports": h["open_ports"]}
                  for h in scan["hosts"]],
        "history": [],
        "latency_24h": None,
        "last_delivery_at": None,
    }


def gather(config: Config) -> tuple[dict | None, str, str | None]:
    """Renvoie (vue, source, erreur de la base). vue vaut None s'il n'y a encore aucune collecte."""
    database_error = None
    if config.database_path.is_file():
        try:
            view = _from_database(config)
            if view is not None:
                return view, "base", None
        except sqlite3.Error as error:
            database_error = str(error)[:300]
    try:
        view = _from_latest_json(config)
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise DashboardError(f"latest.json illisible : {error}") from None
    return view, "latest.json", database_error


# ----------------------------------------------------------------------
# Mise en forme
# ----------------------------------------------------------------------

def e(value) -> str:
    """Échappe TOUTE valeur insérée dans la page (protection contre l'injection de code)."""
    return html.escape("" if value is None else str(value), quote=True)


def fr_number(value, decimals: int = 1) -> str:
    return "—" if value is None else f"{value:.{decimals}f}".replace(".", ",")


def fr_date(iso: str | None) -> str:
    """2026-12-10T10:10:40Z → 10/12/2026 10:10 UTC"""
    if not iso:
        return "—"
    try:
        moment = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except ValueError:
        return iso
    return moment.strftime("%d/%m/%Y %H:%M UTC")


CSS = """
body{font-family:system-ui,-apple-system,"Segoe UI",Arial,sans-serif;margin:0;background:#f4f6f8;color:#1d2733}
header{background:#1f4e79;color:#fff;padding:16px 24px}
header h1{margin:0;font-size:22px}
header p{margin:4px 0 0;opacity:.85}
main{max-width:1100px;margin:0 auto;padding:16px 24px 32px}
.alerte{background:#fdecea;border:1px solid #e0796e;color:#8a1c11;padding:12px 16px;border-radius:6px;margin-bottom:16px;font-weight:600}
.note{background:#fff7e0;border:1px solid #e3c46b;padding:10px 16px;border-radius:6px;margin-bottom:16px}
.cartes{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px}
.carte{background:#fff;border:1px solid #d5dbe1;border-radius:8px;padding:14px 16px}
.carte h2{margin:0 0 6px;font-size:13px;text-transform:uppercase;letter-spacing:.04em;color:#5a6773}
.valeur{font-size:24px;font-weight:700}
.valeur.nom{font-size:18px;overflow-wrap:anywhere}
.detail{color:#5a6773;font-size:13px;margin-top:4px}
.ok{color:#1e7b34}.attention{color:#b35c00}.echec{color:#b3261e}
section{background:#fff;border:1px solid #d5dbe1;border-radius:8px;padding:14px 16px;margin-top:16px}
section h2{margin:0 0 10px;font-size:17px;color:#1f4e79}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #e6eaee}
th{background:#eef2f6}
input{font-size:14px;padding:6px 8px;width:280px;max-width:100%;border:1px solid #b8c2cc;border-radius:4px;margin-bottom:8px}
footer{max-width:1100px;margin:0 auto;padding:0 24px 24px;color:#5a6773;font-size:12px}
code{font-family:Consolas,monospace}
"""

SCRIPT = """
(function () {
  var body = document.body;
  var collected = Date.parse(body.getAttribute('data-collected-at'));
  var staleMinutes = Number(body.getAttribute('data-stale-minutes'));
  var age = document.getElementById('age');
  var banner = document.getElementById('alerte-ancien');
  if (!isNaN(collected)) {
    var minutes = Math.floor((Date.now() - collected) / 60000);
    if (age) { age.textContent = minutes < 1 ? "(il y a moins d'une minute)" : '(il y a ' + minutes + ' min)'; }
    if (banner && minutes > staleMinutes) {
      banner.textContent = 'Données anciennes : aucune nouvelle collecte depuis ' + minutes +
        ' min (seuil : ' + staleMinutes + ' min). Vérifier que la sonde fonctionne.';
      banner.hidden = false;
    }
  }
  var filtre = document.getElementById('filtre');
  var compte = document.getElementById('compte-filtre');
  var periode = Number(body.getAttribute('data-refresh-seconds')) * 1000;
  function planifier() {
    setTimeout(function () {
      if (filtre && filtre.value.trim() !== '') { planifier(); } else { location.reload(); }
    }, periode);
  }
  if (periode > 0) { planifier(); }
  if (filtre) {
    filtre.addEventListener('input', function () {
      var q = filtre.value.trim().toLowerCase();
      var lignes = document.querySelectorAll('#hotes tbody tr');
      var visibles = 0;
      lignes.forEach(function (tr) {
        var ports = (tr.getAttribute('data-ports') || '').split(' ');
        var texte = (tr.getAttribute('data-texte') || '').toLowerCase();
        var ok = q === '' || texte.indexOf(q) !== -1 || (/^[0-9]+$/.test(q) && ports.indexOf(q) !== -1);
        tr.hidden = !ok;
        if (ok) { visibles++; }
      });
      if (compte) { compte.textContent = q === '' ? '' : visibles + ' hôte(s) sur ' + lignes.length; }
    });
  }
})();
"""


def _csp_hash(content: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(content.encode("utf-8")).digest()).decode() + "'"


CSP = ("default-src 'none'; style-src " + _csp_hash(CSS) + "; script-src " + _csp_hash(SCRIPT)
       + "; img-src 'none'; base-uri 'none'; form-action 'none'")


def _scan_class(status: str | None) -> str:
    return {"success": "ok", "partial": "attention", "failed": "echec"}.get(status or "", "")


def render_html(view: dict | None, source: str, database_error: str | None, pending: int,
                stale_minutes: int, page_time: datetime) -> str:
    head = ('<!DOCTYPE html>\n<html lang="fr">\n<head>\n<meta charset="utf-8">\n'
            f'<meta http-equiv="Content-Security-Policy" content="{e(CSP)}">\n'
            f'<noscript><meta http-equiv="refresh" content="{REFRESH_SECONDS}"></noscript>\n'
            '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
            '<title>Seahawks Harvester — tableau de bord</title>\n'
            f'<style>{CSS}</style>\n</head>\n')

    if view is None:
        return (head + f'<body data-collected-at="" data-stale-minutes="0" data-refresh-seconds="{REFRESH_SECONDS}">\n'
                '<header><h1>Seahawks Harvester — tableau de bord local</h1></header>\n'
                '<main><div class="note">Aucune collecte enregistrée pour l’instant. '
                'Le tableau de bord se remplira après la première collecte.</div></main>\n'
                f'<script>{SCRIPT}</script>\n</body>\n</html>\n')

    probe, collection, latency = view["probe"], view["collection"], view["collection"]["latency"]
    scan_status = collection["scan_status"]
    total_ports = sum(len(host["open_ports"]) for host in view["hosts"])

    parts = [head,
             f'<body data-collected-at="{e(collection["generated_at"])}" data-stale-minutes="{stale_minutes}" '
             f'data-refresh-seconds="{REFRESH_SECONDS}">\n',
             '<header><h1>Seahawks Harvester — tableau de bord local</h1>',
             f'<p>Sonde <strong>{e(probe["probe_id"])}</strong> — dernière collecte le '
             f'{e(fr_date(collection["generated_at"]))} <span id="age"></span></p></header>\n<main>\n',
             '<div id="alerte-ancien" class="alerte" hidden></div>\n']

    if source != "base":
        parts.append('<div class="note">Base de données locale indisponible : affichage de la dernière '
                     'mesure seule (latest.json). L’historique reviendra avec la base.</div>\n')

    latency_detail = (f'Cible {e(latency["target"])} — perte {e(fr_number(latency["loss_pct"], 0))} % — '
                      f'min {e(fr_number(latency["min_ms"]))} / max {e(fr_number(latency["max_ms"]))} ms')
    scan_detail = f'Réseau {e(collection["network"])} — {e(fr_number(collection["duration_s"]))} s'
    if collection.get("scan_error"):
        scan_detail += f' — erreur : {e(collection["scan_error"])}'

    parts += [
        '<div class="cartes">\n',
        f'<div class="carte"><h2>Sonde (VM)</h2><div class="valeur nom">{e(probe["hostname"])}</div>'
        f'<div class="detail">Adresse IP {e(probe["ip"])}</div></div>\n',
        f'<div class="carte"><h2>Équipements détectés</h2><div class="valeur">{e(collection["hosts_found"])}</div>'
        f'<div class="detail">{e(total_ports)} port(s) ouvert(s) au total</div></div>\n',
        f'<div class="carte"><h2>Dernier scan</h2><div class="valeur {_scan_class(scan_status)}">'
        f'{e(SCAN_LABELS.get(scan_status, scan_status))}</div><div class="detail">{scan_detail}</div></div>\n',
        f'<div class="carte"><h2>Latence WAN moyenne</h2><div class="valeur'
        f'{"" if latency["avg_ms"] is not None else " echec"}">'
        f'{e(fr_number(latency["avg_ms"]) + " ms" if latency["avg_ms"] is not None else "Aucune réponse")}</div>'
        f'<div class="detail">{latency_detail}</div></div>\n',
        f'<div class="carte"><h2>Version</h2><div class="valeur">{e(probe["version"])}</div>'
        f'<div class="detail">Composant Seahawks Harvester</div></div>\n',
        '</div>\n',
    ]

    # Envoi au centre
    delivery = view.get("last_delivery_at")
    pending_class = "ok" if pending == 0 else "attention"
    parts.append('<section><h2>Envoi au centre (Nester)</h2>'
                 f'<p class="{pending_class}"><strong>{e(pending)}</strong> rapport(s) en attente d’envoi'
                 f'{" — tout est transmis" if pending == 0 else " : ils partiront automatiquement dès que le centre sera joignable"}.</p>'
                 f'<p>Dernière livraison confirmée par le centre : {e(fr_date(delivery)) if delivery else "aucune enregistrée"}.</p>'
                 '</section>\n')

    # Hôtes et ports
    rows = []
    for host in sorted(view["hosts"], key=lambda h: _ip_key(h["ip"])):
        ports = " ".join(str(port) for port in host["open_ports"])
        searchable = f'{host["ip"]} {host["hostname"] or ""}'
        rows.append(f'<tr data-ports="{e(ports)}" data-texte="{e(searchable)}"><td>{e(host["ip"])}</td>'
                    f'<td>{e(host["hostname"] or "—")}</td><td>{e(", ".join(ports.split()) or "aucun")}</td></tr>')
    parts.append('<section><h2>Équipements détectés lors de la dernière collecte</h2>'
                 '<label for="filtre">Rechercher (adresse IP, nom ou numéro de port) :</label><br>'
                 '<input id="filtre" type="search" autocomplete="off" placeholder="ex. 172.16.160.1, routeur, 22"> '
                 '<span id="compte-filtre"></span>'
                 '<table id="hotes"><thead><tr><th>Adresse IP</th><th>Nom (DNS)</th><th>Ports TCP ouverts</th></tr></thead>'
                 f'<tbody>{"".join(rows) or "<tr><td colspan=3>Aucun équipement détecté</td></tr>"}</tbody></table></section>\n')

    # Historique
    if view["history"]:
        lines = []
        for item in view["history"]:
            status = item["scan_status"]
            lines.append(f'<tr><td>{e(fr_date(item["generated_at"]))}</td>'
                         f'<td class="{_scan_class(status)}">{e(SCAN_LABELS.get(status, status))}</td>'
                         f'<td>{e(item["hosts_found"])}</td>'
                         f'<td>{e(fr_number(item["latency_avg_ms"]))}</td>'
                         f'<td>{e(fr_number(item["loss_pct"], 0))}</td>'
                         f'<td>{e(SEND_LABELS.get(item["send_status"], item["send_status"]))}</td></tr>')
        summary = view.get("latency_24h") or {}
        parts.append(f'<section><h2>Historique des {len(view["history"])} dernières collectes</h2>'
                     f'<p>Latence moyenne sur 24 h : <strong>{e(fr_number(summary.get("avg_ms")))} ms</strong> '
                     f'({e(summary.get("collections", 0))} collecte(s)).</p>'
                     '<table><thead><tr><th>Date</th><th>Scan</th><th>Équipements</th><th>Latence (ms)</th>'
                     f'<th>Perte (%)</th><th>Envoi au centre</th></tr></thead><tbody>{"".join(lines)}</tbody></table></section>\n')

    parts.append('</main>\n')
    parts.append(f'<footer>Rapport <code>{e(collection["report_id"])}</code> — SHA-256 '
                 f'<code>{e(collection["sha256"][:16])}…</code> — source : {e("base SQLite locale" if source == "base" else "latest.json")}'
                 f'{" (base : " + e(database_error) + ")" if database_error else ""}'
                 f' — page générée le {e(fr_date(_iso(page_time)))}, rafraîchie toutes les {REFRESH_SECONDS} s (en pause pendant une recherche).</footer>\n')
    parts.append(f'<script>{SCRIPT}</script>\n</body>\n</html>\n')
    return "".join(parts)


def build_status(view: dict | None, source: str, pending: int, config: Config,
                 page_time: datetime) -> dict:
    """Résumé lu par seahawks-status. Aucun secret : ni token, ni URL du Nester."""
    status = {
        "format": 1,
        "page_generated_at": _iso(page_time),
        "interval_minutes": config.interval_minutes,
        "stale_after_minutes": 2 * config.interval_minutes,
        "source": source,
        "sending": {"pending": pending, "last_delivery_at": view.get("last_delivery_at") if view else None},
        "probe": None,
        "last_collection": None,
    }
    if view is not None:
        collection = view["collection"]
        status["probe"] = view["probe"]
        status["last_collection"] = {
            **{key: collection[key] for key in ("generated_at", "report_id", "sha256", "network",
                                                 "scan_status", "duration_s", "hosts_found", "scan_error")},
            "open_ports_total": sum(len(host["open_ports"]) for host in view["hosts"]),
            "latency": collection["latency"],
        }
    return status


# ----------------------------------------------------------------------
# Écriture
# ----------------------------------------------------------------------

def _write_atomic(path: Path, data: bytes) -> None:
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


def write_dashboard(config: Config) -> str:
    """Génère index.html et status.json. Renvoie "ok" ou "error" ; ne lève jamais d'exception."""
    try:
        if not config.www_dir.is_dir():
            raise DashboardError(
                f"dossier {config.www_dir} absent : le créer au déploiement avec "
                f"« install -d -o seahawks -g seahawks-view -m 2750 {config.www_dir} »")
        page_time = _utc_now()
        view, source, database_error = gather(config)
        pending = _pending_reports(config)
        stale = 2 * config.interval_minutes
        page = render_html(view, source, database_error, pending, stale, page_time)
        status = build_status(view, source, pending, config, page_time)
        _write_atomic(config.www_dir / "status.json",
                      (json.dumps(status, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
        _write_atomic(config.www_dir / "index.html", page.encode("utf-8"))
    except (DashboardError, OSError, sqlite3.Error) as error:
        log_event(logging.ERROR, "dashboard_error", "Tableau de bord local non mis à jour",
                  error=str(error)[:300])
        return "error"
    log_event(logging.INFO if source == "base" else logging.WARNING, "dashboard_written",
              "Tableau de bord local mis à jour", source=source, pending=pending,
              collected_at=view["collection"]["generated_at"] if view else None,
              database_error=database_error)
    return "ok"


if __name__ == "__main__":
    os.umask(0o027)
    try:
        configuration = load_config()
    except ConfigError as error:
        print(f"Configuration invalide : {error}", file=sys.stderr)
        sys.exit(1)
    setup_logging(configuration.logs_dir, configuration.probe_id,
                  secrets=(configuration.nester_token,))
    result = write_dashboard(configuration)
    print(f"Tableau de bord : {result} ({configuration.www_dir})")
    sys.exit(0 if result == "ok" else 3)
