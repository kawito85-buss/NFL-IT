import hashlib
import json
import sqlite3
import tempfile
import unittest
import uuid
from pathlib import Path

from nester.src import create_app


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
            }
        )
        self.client = app.test_client()
        self.database_path = storage / "nester.sqlite3"
        self.reports_directory = storage / "reports"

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
        finally:
            connection.close()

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
