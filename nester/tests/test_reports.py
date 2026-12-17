import hashlib
import json
import logging
import sqlite3
import tempfile
import unittest
import uuid
from pathlib import Path

from nester.src import create_app
from nester.src.log import setup_logging, log_event
from nester.src.services.report_repository import initialize_database


REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
PROBE_ID = "harvester-sea-01"
TOKEN = "test-token-for-harvester"


def make_report(report_id: str | None = None) -> dict:
    return {
        "schema_version": "1.0",
        "report_id": report_id or str(uuid.uuid4()),
        "generated_at": "2026-12-03T08:00:00Z",
        "probe": {
            "probe_id": PROBE_ID,
            "hostname": "harvester-sea-01",
            "ip": "192.168.10.10",
            "version": "0.1.0",
        },
        "scan": {
            "network": "192.168.10.0/24",
            "status": "success",
            "started_at": "2026-12-03T07:59:00Z",
            "duration_s": 1.5,
            "hosts_found": 0,
            "hosts": [],
        },
        "wan_latency": {
            "target": "1.1.1.1",
            "samples": 4,
            "avg_ms": 10.5,
            "min_ms": 9.0,
            "max_ms": 12.0,
            "loss_pct": 0,
        },
    }


class ReportEndpointTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        storage = Path(self.temporary_directory.name)
        token_hash = hashlib.sha256(TOKEN.encode("utf-8")).hexdigest()
        app = create_app(
            {
                "TESTING": True,
                "TOKEN_HASHES": {PROBE_ID: token_hash},
                "REPORT_SCHEMA_PATH": REPOSITORY_ROOT
                / "contrat"
                / "report.schema.json",
                "DATABASE_PATH": storage / "nester.sqlite3",
                "REPORTS_DIRECTORY": storage / "reports",
                "LOGS_DIRECTORY": storage / "logs",
            }
        )
        self.client = app.test_client()
        self.database_path = storage / "nester.sqlite3"
        self.reports_directory = storage / "reports"

    def tearDown(self) -> None:
        logger = logging.getLogger("nester")
        for handler in list(logger.handlers):
            handler.close()
            logger.removeHandler(handler)

    def post_report(
        self,
        report: dict,
        token: str = TOKEN,
        raw_report: bytes | None = None,
        digest: str | None = None,
    ):
        body = raw_report or json.dumps(report, separators=(",", ":")).encode("utf-8")
        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "X-Report-SHA256": digest or hashlib.sha256(body).hexdigest(),
        }
        return self.client.post("/api/v1/reports", data=body, headers=headers)

    def test_structured_log_is_valid_json_and_has_no_token(self) -> None:
        log_directory = Path(self.temporary_directory.name) / "logs"
        logger = setup_logging(log_directory)
        log_event(
            logger,
            logging.INFO,
            "report_accepted",
            "Rapport accepté.",
            probe_id=PROBE_ID,
            report_id="3a731b10-3bf8-4bd0-9da2-dfd7ff7c9401",
        )
        for handler in logger.handlers:
            handler.flush()

        log_lines = (log_directory / "nester.log").read_text(
            encoding="utf-8"
        ).splitlines()
        entry = json.loads(log_lines[-1])
        self.assertEqual(entry["event"], "report_accepted")
        self.assertEqual(entry["probe_id"], PROBE_ID)
        self.assertIn("time", entry)
        self.assertNotIn(TOKEN, (log_directory / "nester.log").read_text(
            encoding="utf-8"
        ))
        for handler in list(logger.handlers):
            handler.close()
            logger.removeHandler(handler)

    def test_accepts_and_persists_report_and_last_contact(self) -> None:
        report = make_report()
        body = json.dumps(report, separators=(",", ":")).encode("utf-8")

        response = self.post_report(report, raw_report=body)

        self.assertEqual(response.status_code, 201)
        self.assertEqual(
            response.get_json(),
            {"status": "accepted", "report_id": report["report_id"], "error": None},
        )
        self.assertEqual(
            (self.reports_directory / f"{report['report_id']}.json").read_bytes(),
            body,
        )
        connection = sqlite3.connect(self.database_path)
        try:
            last_contact = connection.execute(
                "SELECT last_contact FROM probes WHERE probe_id = ?", (PROBE_ID,)
            ).fetchone()
            self.assertIsNotNone(last_contact)
            probe = connection.execute(
                "SELECT hostname, ip, version, scan_status, last_scan_at "
                "FROM probes WHERE probe_id = ?",
                (PROBE_ID,),
            ).fetchone()
            self.assertEqual(
                probe,
                (
                    "harvester-sea-01",
                    "192.168.10.10",
                    "0.1.0",
                    "success",
                    "2026-12-03T07:59:00Z",
                ),
            )
        finally:
            connection.close()

    def test_lists_configured_probes_with_status_and_latest_report_details(self) -> None:
        self.post_report(make_report())

        response = self.client.get("/api/v1/probes")

        self.assertEqual(response.status_code, 200)
        probe = response.get_json()["probes"][0]
        self.assertEqual(probe["probe_id"], PROBE_ID)
        self.assertEqual(probe["status"], "connected")
        self.assertEqual(probe["hostname"], "harvester-sea-01")
        self.assertEqual(probe["ip"], "192.168.10.10")
        self.assertEqual(probe["version"], "0.1.0")
        self.assertEqual(probe["scan_status"], "success")
        self.assertEqual(probe["last_scan_at"], "2026-12-03T07:59:00Z")
        self.assertIsNotNone(probe["last_contact"])

    def test_dashboard_renders_probe_inventory(self) -> None:
        self.post_report(make_report())

        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertIn("État des sondes".encode("utf-8"), response.data)
        self.assertIn(b"harvester-sea-01", response.data)
        self.assertIn(b"0.1.0", response.data)
        self.assertIn(b"En ligne", response.data)

    def test_probe_detail_reads_latest_accepted_report(self) -> None:
        self.post_report(make_report())

        response = self.client.get(f"/probes/{PROBE_ID}")

        self.assertEqual(response.status_code, 200)
        self.assertIn("Dernier rapport".encode("utf-8"), response.data)
        self.assertIn(b"harvester-sea-01", response.data)
        self.assertIn(b"10.5 ms", response.data)

        api_response = self.client.get(
            f"/api/v1/probes/{PROBE_ID}/latest-report"
        )
        self.assertEqual(api_response.status_code, 200)
        self.assertEqual(
            api_response.get_json()["report"]["probe"]["probe_id"],
            PROBE_ID,
        )

    def test_probe_detail_returns_404_for_unknown_probe(self) -> None:
        response = self.client.get("/probes/unknown-probe")

        self.assertEqual(response.status_code, 404)
        self.assertIn("Sonde inconnue".encode("utf-8"), response.data)

    def test_latest_report_api_returns_404_before_first_report(self) -> None:
        response = self.client.get(
            f"/api/v1/probes/{PROBE_ID}/latest-report"
        )

        self.assertEqual(response.status_code, 404)
        self.assertEqual(
            response.get_json()["error"],
            "Aucun rapport accepté.",
        )

    def test_lists_configured_probe_that_has_never_contacted_nester(self) -> None:
        self.client.application.config["TOKEN_HASHES"]["harvester-sea-02"] = (
            hashlib.sha256(b"another-test-token").hexdigest()
        )

        response = self.client.get("/api/v1/probes")

        self.assertEqual(response.status_code, 200)
        probes = response.get_json()["probes"]
        self.assertEqual([probe["probe_id"] for probe in probes], [
            "harvester-sea-01",
            "harvester-sea-02",
        ])
        self.assertEqual(probes[1]["status"], "disconnected")
        self.assertIsNone(probes[1]["last_contact"])
        self.assertIsNone(probes[1]["version"])

    def test_database_initialization_migrates_existing_probe_table(self) -> None:
        legacy_database = Path(self.temporary_directory.name) / "legacy.sqlite3"
        connection = sqlite3.connect(legacy_database)
        try:
            connection.execute(
                "CREATE TABLE probes (probe_id TEXT PRIMARY KEY, last_contact TEXT NOT NULL)"
            )
            connection.execute(
                "INSERT INTO probes (probe_id, last_contact) VALUES (?, ?)",
                (PROBE_ID, "2026-12-03T08:00:00Z"),
            )
            connection.commit()
        finally:
            connection.close()

        initialize_database(legacy_database)

        connection = sqlite3.connect(legacy_database)
        try:
            columns = {
                row[1] for row in connection.execute("PRAGMA table_info(probes)")
            }
            last_contact = connection.execute(
                "SELECT last_contact FROM probes WHERE probe_id = ?", (PROBE_ID,)
            ).fetchone()[0]
        finally:
            connection.close()
        self.assertTrue(
            {"hostname", "ip", "version", "scan_status", "last_scan_at"} <= columns
        )
        self.assertEqual(last_contact, "2026-12-03T08:00:00Z")

    def test_duplicate_report_returns_409(self) -> None:
        report = make_report()
        self.assertEqual(self.post_report(report).status_code, 201)

        response = self.post_report(report)

        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.get_json()["status"], "duplicate")

    def test_invalid_token_returns_401(self) -> None:
        response = self.post_report(make_report(), token="wrong-token")

        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.get_json()["status"], "rejected")

    def test_missing_authorization_returns_401(self) -> None:
        report = make_report()
        body = json.dumps(report, separators=(",", ":")).encode("utf-8")

        response = self.client.post(
            "/api/v1/reports",
            data=body,
            headers={
                "Content-Type": "application/json",
                "X-Report-SHA256": hashlib.sha256(body).hexdigest(),
            },
        )

        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.get_json()["status"], "rejected")
        self.assertIsNone(response.get_json()["report_id"])

    def test_invalid_schema_returns_400(self) -> None:
        report = make_report()
        del report["probe"]["hostname"]

        response = self.post_report(report)

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["status"], "rejected")
        self.assertFalse(self.reports_directory.exists())

    def test_non_v4_report_id_returns_400(self) -> None:
        report = make_report("00000000-0000-1000-8000-000000000001")

        response = self.post_report(report)

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["status"], "rejected")

    def test_invalid_cidr_returns_400(self) -> None:
        report = make_report()
        report["scan"]["network"] = "999.999.999.0/99"

        response = self.post_report(report)

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["status"], "rejected")

    def test_probe_id_mismatch_returns_403(self) -> None:
        report = make_report()
        report["probe"]["probe_id"] = "another-probe-01"

        response = self.post_report(report)

        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.get_json()["status"], "rejected")

    def test_invalid_digest_returns_400(self) -> None:
        response = self.post_report(make_report(), digest="0" * 64)

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["status"], "rejected")

    def test_missing_digest_returns_400(self) -> None:
        report = make_report()
        body = json.dumps(report, separators=(",", ":")).encode("utf-8")

        response = self.client.post(
            "/api/v1/reports",
            data=body,
            headers={
                "Authorization": f"Bearer {TOKEN}",
                "Content-Type": "application/json",
            },
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["status"], "rejected")

    def test_silent_probe_is_reported_disconnected_in_api_and_dashboard(self) -> None:
        self.client.application.config["TOKEN_HASHES"]["harvester-sea-02"] = (
            hashlib.sha256(b"silent-probe-token").hexdigest()
        )

        api_response = self.client.get("/api/v1/probes")
        probes = {
            probe["probe_id"]: probe
            for probe in api_response.get_json()["probes"]
        }
        self.assertEqual(probes["harvester-sea-02"]["status"], "disconnected")
        self.assertIsNone(probes["harvester-sea-02"]["last_contact"])

        dashboard = self.client.get("/")
        self.assertEqual(dashboard.status_code, 200)
        self.assertIn(b"harvester-sea-02", dashboard.data)
        self.assertIn(b"Hors ligne", dashboard.data)

    def test_systemd_service_runs_non_root_with_gunicorn_hardening(self) -> None:
        service = (
            REPOSITORY_ROOT / "nester" / "config" / "nester.service"
        ).read_text(encoding="utf-8")

        self.assertIn("User=nester", service)
        self.assertIn("Group=nester", service)
        self.assertIn("gunicorn", service)
        self.assertIn("NoNewPrivileges=true", service)
        self.assertIn("ProtectSystem=strict", service)
        self.assertIn("EnvironmentFile=", service)

    def test_oversized_report_returns_json_413(self) -> None:
        body = b" " * 1_000_001
        response = self.post_report(
            make_report(),
            raw_report=body,
            digest=hashlib.sha256(body).hexdigest(),
        )

        self.assertEqual(response.status_code, 413)
        self.assertEqual(response.get_json()["status"], "rejected")
        self.assertEqual(set(response.get_json()), {"status", "report_id", "error"})


if __name__ == "__main__":
    unittest.main()
