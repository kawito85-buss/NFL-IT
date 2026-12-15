"""Outils communs aux tests du Harvester (H-16).

Les tests n'utilisent ni nmap, ni ping, ni réseau extérieur : scans et pings sont
simulés, et tout échange réseau reste sur 127.0.0.1 (sujet : « pas de tests intrusifs »).

Lancement, depuis la racine du dépôt :
    python -m unittest discover -s harvester/tests -v
"""

import copy
import logging
import os
import shutil
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

HARVESTER_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = HARVESTER_DIR / "src"
BIN_DIR = HARVESTER_DIR / "bin"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from config import Config  # noqa: E402  (après l'ajout de src/ au chemin)

TOKEN = "jeton-de-test-" + "x" * 40

SAMPLE = {
    "schema_version": "1.0",
    "report_id": "",
    "generated_at": "2026-12-10T09:00:00Z",
    "probe": {"probe_id": "harvester-sea-01", "hostname": "cxp-agiannetto-harvester-1",
              "ip": "172.16.160.14", "version": "0.5.0"},
    "scan": {"network": "172.16.160.0/24", "status": "success",
             "started_at": "2026-12-10T08:59:40Z", "duration_s": 18.4, "hosts_found": 2,
             "hosts": [{"ip": "172.16.160.1", "hostname": None, "open_ports": [22, 443]},
                       {"ip": "172.16.160.14", "hostname": "harvester", "open_ports": []}],
             "error": None},
    "wan_latency": {"target": "9.9.9.9", "samples": 5, "avg_ms": 12.3, "min_ms": 11.0,
                    "max_ms": 14.1, "loss_pct": 0.0},
}


def make_report(**changes) -> dict:
    """Rapport conforme au contrat. make_report(scan__status="failed") modifie un champ."""
    report = copy.deepcopy(SAMPLE)
    report["report_id"] = str(uuid.uuid4())
    for key, value in changes.items():
        section, _, field = key.partition("__")
        if field:
            report[section][field] = value
        else:
            report[section] = value
    return report


def make_config(base: Path, **changes) -> Config:
    values = dict(probe_id="harvester-sea-01", scan_network="172.16.160.0/24", top_ports=100,
                  latency_target="9.9.9.9", latency_count=5, interval_minutes=15,
                  nester_url="https://127.0.0.1:1/api/v1/reports", nester_token=TOKEN,
                  base_dir=base)
    values.update(changes)
    return Config(**values)


class HarvesterTestCase(unittest.TestCase):
    """Arborescence /opt/seahawks complète dans un dossier temporaire, journal compris."""

    def setUp(self):
        self.old_umask = os.umask(0o027)
        self.base = Path(tempfile.mkdtemp(prefix="seahawks-test-"))
        for sub in ("reports/outbox", "reports/rejected", "logs", "www"):
            (self.base / sub).mkdir(parents=True)
        from log import setup_logging
        setup_logging(self.base / "logs", "harvester-sea-01", secrets=(TOKEN,))
        self.config = make_config(self.base)

    def tearDown(self):
        for handler in list(logging.getLogger("seahawks").handlers):
            handler.close()
            logging.getLogger("seahawks").removeHandler(handler)
        shutil.rmtree(self.base, ignore_errors=True)
        os.umask(self.old_umask)

    def log_lines(self) -> list[dict]:
        import json
        path = self.base / "logs" / "harvester.log"
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []

    def events(self) -> list[str]:
        return [entry["event"] for entry in self.log_lines()]
