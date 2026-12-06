"""Découverte des hôtes actifs du réseau autorisé (H-04).

Lance un « ping scan » nmap (-sn) sur la plage SEAHAWKS_SCAN_NETWORK, SANS
privilèges (--unprivileged) : la découverte se fait par tentatives de connexion
TCP sur une liste de ports courants. Aucun root ni setcap n'est nécessaire
(décision H-13).

Le résultat suit la forme du bloc « scan » du contrat d'échange v1.0
(contrat/report.schema.json). Les ports ouverts (open_ports) restent vides ici :
ils seront remplis par le scan de ports (H-05).

Test manuel :
    SEAHAWKS_ENV_FILE=~/test.env python3 discovery.py
"""

from __future__ import annotations

import ipaddress
import json
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

import nmap  # bibliothèque python-nmap

from config import Config, ConfigError, load_config

# Ports testés pour détecter un hôte sans privilèges :
#   22 SSH, 80/443/8080 web, 135/139/445 Windows (RPC, NetBIOS, SMB), 3389 RDP.
# Mesures sur un /24 domestique (06/12/2026) :
#   TCP 80/443 seuls : 5 hôtes en 3 s ; cette liste + -T4 --max-retries 1 : 7 hôtes en 22 s ;
#   ARP avec privilèges : 8 hôtes en 4 s (écarté : nécessite setcap ou root).
DISCOVERY_PORTS = (22, 80, 135, 139, 443, 445, 3389, 8080)

NMAP_ARGUMENTS = (
    "-sn --unprivileged "
    f"-PS{','.join(str(port) for port in DISCOVERY_PORTS)} "
    "-T4 --max-retries 1"
)

# Garde-fou : un scan qui dépasse cette durée est interrompu (status « failed »).
SCAN_TIMEOUT_S = 300


@dataclass
class DiscoveryResult:
    """Résultat d'une découverte, prêt à être repris dans le bloc « scan » du rapport."""

    network: str
    started_at: str
    status: str = "success"  # success | partial | failed (contrat)
    duration_s: float = 0.0
    hosts: list[dict] = field(default_factory=list)
    error: str | None = None

    def to_contract(self) -> dict:
        """Bloc « scan » conforme au contrat d'échange v1.0."""
        return {
            "network": self.network,
            "status": self.status,
            "started_at": self.started_at,
            "duration_s": self.duration_s,
            "hosts_found": len(self.hosts),
            "hosts": self.hosts,
            "error": self.error,
        }


def _utc_now() -> str:
    """Date et heure UTC au format du contrat : 2026-12-06T13:05:00Z."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def discover_hosts(config: Config, scanner: nmap.PortScanner | None = None) -> DiscoveryResult:
    """Découvre les hôtes actifs de config.scan_network. Ne lève pas d'exception :
    une erreur est renvoyée dans le résultat (status « failed » et message)."""

    # Double vérification : la plage doit être un réseau IPv4 valide (déjà contrôlé par H-03).
    network = str(ipaddress.IPv4Network(config.scan_network, strict=True))
    result = DiscoveryResult(network=network, started_at=_utc_now())
    start = time.monotonic()

    try:
        scanner = scanner or nmap.PortScanner()
        scanner.scan(hosts=network, arguments=NMAP_ARGUMENTS, timeout=SCAN_TIMEOUT_S)
    except nmap.PortScannerTimeout:
        result.status = "failed"
        result.error = f"Scan interrompu après {SCAN_TIMEOUT_S} s"
    except nmap.PortScannerError as error:
        result.status = "failed"
        result.error = f"Erreur nmap : {error}".strip()[:500]
    else:
        for ip in scanner.all_hosts():
            if scanner[ip].state() != "up":
                continue
            result.hosts.append({
                "ip": ip,
                "hostname": scanner[ip].hostname() or None,  # nom DNS inverse, sinon null
                "open_ports": [],                             # rempli par H-05
            })
        # Tri numérique des adresses (192.168.1.2 avant 192.168.1.10).
        result.hosts.sort(key=lambda host: ipaddress.IPv4Address(host["ip"]))

        # nmap a signalé des erreurs mais a tout de même produit des résultats.
        nmap_errors = scanner.scaninfo().get("error")
        if nmap_errors:
            result.status = "partial" if result.hosts else "failed"
            result.error = " | ".join(str(line).strip() for line in nmap_errors)[:500]

    result.duration_s = round(time.monotonic() - start, 2)
    return result


if __name__ == "__main__":
    try:
        configuration = load_config()
    except ConfigError as error:
        print(f"Configuration invalide : {error}", file=sys.stderr)
        sys.exit(1)

    print(f"Découverte sur {configuration.scan_network} ({NMAP_ARGUMENTS})…", file=sys.stderr)
    discovery = discover_hosts(configuration)
    print(json.dumps(discovery.to_contract(), indent=2, ensure_ascii=False))
    sys.exit(0 if discovery.status != "failed" else 2)
