"""Chargement et validation de la configuration du Seahawks Harvester (H-03).

La configuration est lue dans un fichier .env au format CLE=valeur :
  - par défaut /opt/seahawks/config/.env ;
  - ou le fichier indiqué par la variable d'environnement SEAHAWKS_ENV_FILE.

Les valeurs reprises dans le rapport (probe_id, scan.network, wan_latency) suivent
le contrat d'échange v1.0 (contrat/CONTRAT_ECHANGE.md et report.schema.json).

Aucun secret n'est écrit dans le code. Le fichier .env doit être en 600
(lisible uniquement par le compte seahawks), sinon le chargement est refusé.

Test manuel :
    SEAHAWKS_ENV_FILE=~/test.env python3 config.py
"""

from __future__ import annotations

import ipaddress
import os
import re
import stat
import sys
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

DEFAULT_ENV_FILE = "/opt/seahawks/config/.env"

# Garde-fou : on ne scanne jamais plus de 256 adresses au total (un /24).
MAX_SCAN_ADDRESSES = 256

# Même motif que probe.probe_id dans contrat/report.schema.json.
PROBE_ID_PATTERN = re.compile(r"^[a-z0-9-]{3,64}$")
MIN_TOKEN_LENGTH = 32


class ConfigError(Exception):
    """Configuration absente, illisible ou invalide."""


@dataclass(frozen=True)
class Config:
    """Configuration validée du Harvester (lecture seule)."""

    probe_id: str
    scan_network: str  # une seule plage IPv4 en CIDR : champ scan.network du rapport
    top_ports: int
    latency_target: str
    latency_count: int
    interval_minutes: int
    nester_url: str
    nester_token: str = field(repr=False)  # jamais affiché, jamais journalisé
    ca_bundle: Path | None = None
    base_dir: Path = Path("/opt/seahawks")
    retention_days: int = 30  # H-14 : durée de conservation de l'historique local

    @property
    def reports_dir(self) -> Path:
        return self.base_dir / "reports"

    @property
    def outbox_dir(self) -> Path:
        return self.reports_dir / "outbox"

    @property
    def rejected_dir(self) -> Path:
        return self.reports_dir / "rejected"

    @property
    def logs_dir(self) -> Path:
        return self.base_dir / "logs"

    @property
    def data_dir(self) -> Path:
        return self.base_dir / "data"

    @property
    def database_path(self) -> Path:
        """Base SQLite locale (H-17) : stockage de consultation, en plus des fichiers JSON."""
        return self.data_dir / "harvester.sqlite3"

    @property
    def www_dir(self) -> Path:
        """Tableau de bord local (H-10) : seul dossier lisible par le groupe seahawks-view."""
        return self.base_dir / "www"


# ----------------------------------------------------------------------
# Lecture du fichier
# ----------------------------------------------------------------------

def _read_env_file(path: Path) -> dict[str, str]:
    """Lit un fichier CLE=valeur et vérifie qu'il n'est lisible que par son propriétaire."""
    if not path.is_file():
        raise ConfigError(f"Fichier de configuration introuvable : {path}")

    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise ConfigError(
            f"{path} est accessible à d'autres comptes (droits {mode:o}) : "
            f"attendu 600 (chmod 600 {path})"
        )

    values: dict[str, str] = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ConfigError(f"{path}, ligne {number} : format attendu CLE=valeur")
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


# ----------------------------------------------------------------------
# Validation de chaque paramètre
# ----------------------------------------------------------------------

def _required(values: dict[str, str], key: str) -> str:
    value = values.get(key, "")
    if not value:
        raise ConfigError(f"Paramètre obligatoire manquant ou vide : {key}")
    return value


def _integer(values: dict[str, str], key: str, minimum: int, maximum: int) -> int:
    raw = _required(values, key)
    try:
        number = int(raw)
    except ValueError:
        raise ConfigError(f"{key} doit être un nombre entier (reçu : « {raw} »)") from None
    if not minimum <= number <= maximum:
        raise ConfigError(f"{key} doit être compris entre {minimum} et {maximum} (reçu : {number})")
    return number


def _optional_integer(values: dict[str, str], key: str, default: int,
                      minimum: int, maximum: int) -> int:
    """Paramètre facultatif : valeur par défaut s'il est absent ou vide, sinon validé."""
    if not values.get(key):
        return default
    return _integer(values, key, minimum, maximum)


def _probe_id(values: dict[str, str]) -> str:
    probe_id = _required(values, "SEAHAWKS_PROBE_ID")
    if not PROBE_ID_PATTERN.fullmatch(probe_id):
        raise ConfigError(
            "SEAHAWKS_PROBE_ID : 3 à 64 caractères, minuscules, chiffres et tirets "
            "(motif du contrat d'échange) "
            f"(reçu : « {probe_id} »)"
        )
    return probe_id


def _scan_network(values: dict[str, str]) -> str:
    """Plage autorisée : un seul réseau IPv4 privé en CIDR, 256 adresses au maximum.

    Le contrat d'échange (champ scan.network) attend UNE plage IPv4 par rapport.
    """
    raw = _required(values, "SEAHAWKS_SCAN_NETWORK")
    try:
        network = ipaddress.ip_network(raw, strict=True)
    except ValueError as error:
        raise ConfigError(f"SEAHAWKS_SCAN_NETWORK invalide « {raw} » : {error}") from None
    if network.version != 4:
        raise ConfigError("SEAHAWKS_SCAN_NETWORK doit être une plage IPv4 (contrat : scan.network)")
    if not network.is_private:
        raise ConfigError(f"SEAHAWKS_SCAN_NETWORK refusé « {raw} » : seuls les réseaux privés sont autorisés")
    if network.num_addresses > MAX_SCAN_ADDRESSES:
        raise ConfigError(
            f"SEAHAWKS_SCAN_NETWORK couvre {network.num_addresses} adresses : "
            f"maximum autorisé {MAX_SCAN_ADDRESSES} (un /24)"
        )
    return str(network)


def _latency_target(values: dict[str, str]) -> str:
    target = _required(values, "SEAHAWKS_LATENCY_TARGET")
    # Adresse IP ou nom d'hôte simple : pas d'espace ni de caractère d'option.
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}", target):
        raise ConfigError(f"SEAHAWKS_LATENCY_TARGET invalide : « {target} »")
    return target


def _nester_url(values: dict[str, str]) -> str:
    url = _required(values, "SEAHAWKS_NESTER_URL")
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ConfigError("SEAHAWKS_NESTER_URL doit être une adresse https:// complète")
    return url


def _nester_token(values: dict[str, str]) -> str:
    token = _required(values, "SEAHAWKS_NESTER_TOKEN")
    if len(token) < MIN_TOKEN_LENGTH:
        raise ConfigError(f"SEAHAWKS_NESTER_TOKEN trop court : {MIN_TOKEN_LENGTH} caractères minimum")
    return token


def _ca_bundle(values: dict[str, str]) -> Path | None:
    raw = values.get("SEAHAWKS_CA_BUNDLE", "")
    if not raw:
        return None
    path = Path(raw)
    if not path.is_file():
        raise ConfigError(f"SEAHAWKS_CA_BUNDLE introuvable : {path}")
    return path


# ----------------------------------------------------------------------
# Point d'entrée
# ----------------------------------------------------------------------

def load_config(path: str | os.PathLike[str] | None = None) -> Config:
    """Charge, valide et renvoie la configuration. Lève ConfigError en cas de problème."""
    env_path = Path(path or os.environ.get("SEAHAWKS_ENV_FILE", DEFAULT_ENV_FILE)).expanduser()
    values = _read_env_file(env_path)

    return Config(
        probe_id=_probe_id(values),
        scan_network=_scan_network(values),
        top_ports=_integer(values, "SEAHAWKS_TOP_PORTS", 1, 1000),
        latency_target=_latency_target(values),
        latency_count=_integer(values, "SEAHAWKS_LATENCY_COUNT", 1, 20),
        interval_minutes=_integer(values, "SEAHAWKS_INTERVAL_MINUTES", 1, 1440),
        nester_url=_nester_url(values),
        nester_token=_nester_token(values),
        ca_bundle=_ca_bundle(values),
        base_dir=Path(values.get("SEAHAWKS_BASE_DIR") or "/opt/seahawks"),
        retention_days=_optional_integer(values, "SEAHAWKS_RETENTION_DAYS", 30, 1, 365),
    )


if __name__ == "__main__":
    try:
        config = load_config()
    except ConfigError as error:
        print(f"Configuration invalide : {error}", file=sys.stderr)
        sys.exit(1)
    print("Configuration valide :")
    print(config)  # le token n'apparaît pas (repr=False)
