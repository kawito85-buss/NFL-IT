"""Tests du rapport JSON, de la version et de la collecte complète hors ligne (H-07, H-08)."""

import hashlib
import json
import stat
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from support import HARVESTER_DIR, HarvesterTestCase, make_report

import dashboard
import report as report_module
from discovery import DiscoveryResult
from latency import LatencyResult
from report import (ReportError, build_report, read_version, report_filename, serialize,
                    validation_errors, write_atomic)
from retention import apply_retention
from sender import send_pending


class VersionTests(HarvesterTestCase):
    def write(self, text):
        path = self.base / "VERSION"
        path.write_text(text, encoding="utf-8")
        return path

    def test_repository_version_file_is_valid(self):
        version = read_version(HARVESTER_DIR / "VERSION")
        self.assertRegex(version, r"^\d+\.\d+\.\d+$")
        self.assertNotIn("version_date_invalid", self.events())

    def test_number_only_goes_to_report(self):
        self.assertEqual(read_version(self.write("1.2.3 2026-12-11T10:00Z\n")), "1.2.3")

    def test_invalid_number_blocks(self):
        for text in ("", "v1.2", "1.2.3-rc1 2026-12-11T10:00Z", "1.2"):
            with self.subTest(text=text), self.assertRaises(ReportError):
                read_version(self.write(text))

    def test_bad_date_only_warns(self):
        self.assertEqual(read_version(self.write("1.2.3 hier\n")), "1.2.3")
        self.assertIn("version_date_invalid", self.events())


class ReportTests(HarvesterTestCase):
    def build(self, **scan_changes):
        scan = DiscoveryResult(network="172.16.160.0/24", started_at="2026-12-11T10:00:00Z",
                               duration_s=12.5,
                               hosts=[{"ip": "172.16.160.1", "hostname": None, "open_ports": [22]}])
        for key, value in scan_changes.items():
            setattr(scan, key, value)
        latency = LatencyResult(target="9.9.9.9", samples=5, avg_ms=18.2, min_ms=17.0,
                                max_ms=19.9, loss_pct=0.0)
        when = datetime(2026, 12, 11, 10, 0, 30, tzinfo=timezone.utc)
        return build_report(self.config, scan, latency, "0.5.0", "172.16.160.14", when), when

    def test_built_report_conforms_to_contract_schema(self):
        report, _ = self.build()
        self.assertEqual(validation_errors(report, serialize(report)), [])
        self.assertEqual(list(report), ["schema_version", "report_id", "generated_at",
                                        "probe", "scan", "wan_latency"])   # ordre du contrat

    def test_failed_scan_still_conforms(self):
        report, _ = self.build(status="failed", hosts=[], error="nmap introuvable")
        self.assertEqual(validation_errors(report, serialize(report)), [])

    def test_non_conforming_reports_are_detected(self):
        report = make_report(scan__hosts_found=5)
        self.assertTrue(any("hosts_found" in e for e in validation_errors(report, serialize(report))))
        report = make_report(probe__version="0.5.0-dev")
        self.assertTrue(validation_errors(report, serialize(report)))
        report = make_report()
        report["champ_inconnu"] = 1
        self.assertTrue(validation_errors(report, serialize(report)))

    def test_filename_follows_contract(self):
        _, when = self.build()
        self.assertEqual(report_filename("harvester-sea-01", when),
                         "report_harvester-sea-01_20261211T100030Z.json")

    def test_atomic_write_rights_and_no_leftover(self):
        path = self.base / "reports" / "x.json"
        write_atomic(path, b"{}\n")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)
        self.assertEqual([p.name for p in path.parent.glob(".tmp_*")], [])


class OfflineCollectionTests(HarvesterTestCase):
    """Collecte complète comme le service systemd, mais scan et ping simulés,
    et Nester injoignable (127.0.0.1:1) : mode déconnecté."""

    def test_full_collection_in_disconnected_mode(self):
        scan = DiscoveryResult(network="172.16.160.0/24", started_at="2026-12-11T10:00:00Z",
                               duration_s=3.0,
                               hosts=[{"ip": "172.16.160.1", "hostname": None, "open_ports": [22, 80]}])
        latency = LatencyResult(target="9.9.9.9", samples=5, avg_ms=18.0, min_ms=17.0,
                                max_ms=19.0, loss_pct=0.0)
        with mock.patch.object(report_module, "discover_hosts", return_value=scan), \
             mock.patch.object(report_module, "measure_latency", return_value=latency), \
             mock.patch.object(report_module, "probe_ip", return_value="172.16.160.14"):
            summary = report_module.collect(self.config)
        self.assertEqual((summary["status"], summary["database"]), ("ok", "ok"))

        name = Path(summary["file"]).name
        data = (self.base / "reports" / name).read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), summary["sha256"])
        self.assertEqual((self.base / "reports" / "outbox" / name).read_bytes(), data)
        self.assertEqual((self.base / "reports" / "latest.json").read_bytes(), data)

        sending = send_pending(self.config)
        self.assertEqual(sending.remaining, 1)                 # file conservée
        self.assertFalse(sending.needs_action)                 # Nester injoignable : pas d'alerte
        self.assertEqual(apply_retention(self.config)["status"], "ok")
        self.assertEqual(dashboard.write_dashboard(self.config), "ok")
        status = json.loads((self.base / "www" / "status.json").read_text())
        self.assertEqual(status["sending"]["pending"], 1)
        self.assertEqual(status["last_collection"]["hosts_found"], 1)
        for event in ("collection_started", "report_written", "send_stopped", "dashboard_written"):
            self.assertIn(event, self.events())


if __name__ == "__main__":
    unittest.main()
