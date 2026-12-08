"""Mesure de la latence WAN de la sonde (H-06).

Envoie SEAHAWKS_LATENCY_COUNT pings ICMP vers SEAHAWKS_LATENCY_TARGET avec la
bibliothèque icmplib, SANS privilèges (privileged=False) : icmplib utilise les
sockets ICMP non privilégiés du noyau Linux, autorisés par
net.ipv4.ping_group_range (Debian : « 0 2147483647 », soit tous les groupes).
Aucun root ni setcap n'est nécessaire (décision H-13).

Le résultat suit le bloc « wan_latency » du contrat d'échange v1.0
(contrat/report.schema.json) : target, samples, avg_ms, min_ms, max_ms, loss_pct.
Si aucun ping n'obtient de réponse : avg/min/max à null et loss_pct à 100.

Test manuel :
    SEAHAWKS_ENV_FILE=~/test.env python3 latency.py
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from typing import Callable

from icmplib import ping as icmp_ping
from icmplib.exceptions import ICMPLibError, NameLookupError, SocketPermissionError

from config import Config, ConfigError, load_config

# Délai entre deux pings et délai d'attente d'une réponse, en secondes.
# Mesuré le 07/12/2026 : 5 pings vers 9.9.9.9 en environ 2 s.
PING_INTERVAL_S = 0.5
PING_TIMEOUT_S = 2.0


@dataclass
class LatencyResult:
    """Résultat d'une mesure. to_contract() donne le bloc « wan_latency » du rapport."""

    target: str
    samples: int
    avg_ms: float | None = None
    min_ms: float | None = None
    max_ms: float | None = None
    loss_pct: float = 100.0
    # Cause d'un échec, pour les journaux (H-09). Absent du rapport :
    # le schéma du bloc wan_latency refuse tout champ supplémentaire.
    error: str | None = None

    def to_contract(self) -> dict:
        """Bloc « wan_latency » conforme au contrat d'échange v1.0."""
        return {
            "target": self.target,
            "samples": self.samples,
            "avg_ms": self.avg_ms,
            "min_ms": self.min_ms,
            "max_ms": self.max_ms,
            "loss_pct": self.loss_pct,
        }


def measure_latency(config: Config, pinger: Callable = icmp_ping) -> LatencyResult:
    """Mesure la latence vers config.latency_target. Ne lève pas d'exception :
    en cas d'échec, les temps valent None, la perte 100 % et la cause est dans error."""

    result = LatencyResult(target=config.latency_target, samples=config.latency_count)

    try:
        host = pinger(
            config.latency_target,
            count=config.latency_count,
            interval=PING_INTERVAL_S,
            timeout=PING_TIMEOUT_S,
            privileged=False,
        )
    except SocketPermissionError:
        result.error = ("Ping sans privilèges refusé par le système : "
                        "vérifier net.ipv4.ping_group_range")
        return result
    except NameLookupError:
        result.error = f"Nom de cible introuvable : {config.latency_target}"
        return result
    except (ICMPLibError, OSError) as error:
        result.error = f"Erreur de mesure : {error}"[:500]
        return result

    # icmplib exprime la perte en fraction (0.0 à 1.0) ; le contrat attend 0 à 100.
    result.loss_pct = round(host.packet_loss * 100, 1)

    if host.packets_received > 0:
        result.avg_ms = round(host.avg_rtt, 2)
        result.min_ms = round(host.min_rtt, 2)
        result.max_ms = round(host.max_rtt, 2)
    else:
        # Aucune réponse : icmplib renvoie 0.0, ce qui ferait croire à une latence nulle.
        result.error = f"Aucune réponse de {config.latency_target}"

    return result


if __name__ == "__main__":
    try:
        configuration = load_config()
    except ConfigError as error:
        print(f"Configuration invalide : {error}", file=sys.stderr)
        sys.exit(1)

    print(f"Mesure de latence vers {configuration.latency_target} "
          f"({configuration.latency_count} pings)…", file=sys.stderr)
    measure = measure_latency(configuration)
    if measure.error:
        print(f"Attention : {measure.error}", file=sys.stderr)
    print(json.dumps(measure.to_contract(), indent=2, ensure_ascii=False))
    sys.exit(0 if measure.avg_ms is not None else 2)
