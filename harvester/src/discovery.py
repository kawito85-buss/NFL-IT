"""Découverte des hôtes actifs et de leurs ports TCP ouverts (H-04, H-05).

Un seul appel nmap sur la plage SEAHAWKS_SCAN_NETWORK, SANS privilèges
(--unprivileged), aucun root ni setcap (décision H-13) :
  1. découverte des hôtes par tentatives de connexion TCP sur une liste de
     ports courants (H-04) ;
  2. sur les seuls hôtes actifs, scan « connect » (-sT) des SEAHAWKS_TOP_PORTS
     ports les plus courants (H-05). Seul le numéro des ports ouverts est
     conservé : pas de nom de service ni de version (-sV non utilisé).

Le résultat suit la forme du bloc « scan » du contrat d'échange v1.0
(contrat/report.schema.json) : open_ports est une liste d'entiers triés.

Le scan -sT ouvre de vraies connexions TCP : elles apparaissent dans les
journaux des machines scannées. À n'utiliser que sur un réseau autorisé.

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

# Scan des ports (H-05). Mesures sur 172.16.160.0/24, lab EPSI (08/12/2026), 3 hôtes actifs :
#   découverte seule (-sn) : ~22 s ; --top-ports 100 : 27 s ; --top-ports 1000 : 26 s,
#   mêmes ports ouverts. Les ports fermés répondent par un refus immédiat : le coût
#   vient surtout de la découverte. Derrière un pare-feu qui ignore les paquets
#   (ports « filtered »), la durée augmente avec le nombre de ports : 100 par défaut.
# Pas d'option --open : nmap n'afficherait plus les hôtes actifs sans aucun port
# ouvert, qui disparaîtraient du rapport. Le filtre sur l'état « open » est fait ici.


def nmap_arguments(top_ports: int) -> str:
    """Arguments nmap : découverte H-04 puis scan connect des top_ports ports les plus courants."""
    return (
        "--unprivileged "
        f"-PS{','.join(str(port) for port in DISCOVERY_PORTS)} "
        f"-sT --top-ports {top_ports} "
        "-T4 --max-retries 1"
    )


# Garde-fou : un scan qui dépasse cette durée est interrompu (status « failed »).
# Pas de --host-timeout : nmap retirerait l'hôte trop lent des résultats.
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


def _open_ports(host: nmap.PortScannerHostDict) -> list[int]:
    """Numéros des ports TCP à l'état « open », triés (fermés et filtrés ignorés)."""
    tcp = host.get("tcp", {})
    return sorted(int(port) for port, info in tcp.items() if info.get("state") == "open")


def discover_hosts(config: Config, scanner: nmap.PortScanner | None = None) -> DiscoveryResult:
    """Découvre les hôtes actifs de config.scan_network et leurs ports TCP ouverts.
    Ne lève pas d'exception : une erreur est renvoyée dans le résultat
    (status « failed » et message)."""

    # Double vérification : la plage doit être un réseau IPv4 valide (déjà contrôlé par H-03).
    network = str(ipaddress.IPv4Network(config.scan_network, strict=True))
    result = DiscoveryResult(network=network, started_at=_utc_now())
    start = time.monotonic()

    try:
        scanner = scanner or nmap.PortScanner()
        scanner.scan(hosts=network, arguments=nmap_arguments(config.top_ports),
                     timeout=SCAN_TIMEOUT_S)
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
                "open_ports": _open_ports(scanner[ip]),      # H-05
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

    arguments = nmap_arguments(configuration.top_ports)
    print(f"Découverte sur {configuration.scan_network} ({arguments})…", file=sys.stderr)
    discovery = discover_hosts(configuration)
    print(json.dumps(discovery.to_contract(), indent=2, ensure_ascii=False))
    sys.exit(0 if discovery.status != "failed" else 2)
