"""Tests de l'envoi au Nester (H-11), face à un faux Nester HTTPS sur 127.0.0.1.

Un certificat jetable est créé pour chaque série de tests (openssl) : le TLS est
réellement vérifié, comme en production. Sans openssl, ces tests sont ignorés."""

import hashlib
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from support import TOKEN, HarvesterTestCase, make_config, make_report

from report import serialize
from sender import send_pending


def make_certificate(directory: Path, name: str) -> tuple[Path, Path]:
    cert, key = directory / f"{name}.crt", directory / f"{name}.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-keyout", str(key), "-out", str(cert), "-subj", "/CN=127.0.0.1",
                    "-addext", "subjectAltName=IP:127.0.0.1"],
                   check=True, capture_output=True)
    return cert, key


class FakeNester(BaseHTTPRequestHandler):
    answers: list[int] = []         # codes à renvoyer, dans l'ordre
    received: list[dict] = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        FakeNester.received.append({"headers": {k.lower(): v for k, v in self.headers.items()}, "body": body, "path": self.path})
        code = FakeNester.answers.pop(0) if FakeNester.answers else 201
        self.send_response(code)
        if 300 <= code < 400:
            self.send_header("Location", "https://ailleurs.example/vol-du-token")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        pass


@unittest.skipUnless(shutil.which("openssl"), "openssl absent : certificat de test impossible")
class SenderTests(HarvesterTestCase):
    @classmethod
    def setUpClass(cls):
        cls.certs = Path(tempfile.mkdtemp())
        cls.cert, key = make_certificate(cls.certs, "nester")
        cls.other_cert, _ = make_certificate(cls.certs, "autre")
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeNester)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cls.cert, key)
        cls.server.socket = context.wrap_socket(cls.server.socket, server_side=True)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        shutil.rmtree(cls.certs, ignore_errors=True)

    def setUp(self):
        super().setUp()
        FakeNester.answers, FakeNester.received = [], []
        self.config = make_config(self.base, ca_bundle=self.cert,
                                  nester_url=f"https://127.0.0.1:{self.port}/api/v1/reports")

    def queue(self, count=3):
        names = []
        for second in range(count):
            name = f"report_harvester-sea-01_20261211T1000{second:02d}Z.json"
            (self.base / "reports" / "outbox" / name).write_bytes(serialize(make_report()))
            names.append(name)
        return names

    def outbox(self):
        return sorted(p.name for p in (self.base / "reports" / "outbox").glob("report_*.json"))

    def test_201_and_409_empty_the_queue_oldest_first(self):
        names = self.queue(3)
        FakeNester.answers = [201, 409, 201]
        result = send_pending(self.config)
        self.assertEqual((len(result.delivered), len(result.duplicates), result.remaining), (2, 1, 0))
        self.assertEqual(self.outbox(), [])
        self.assertEqual(len(FakeNester.received), 3)
        delivered_in_order = result.delivered[:1] + result.duplicates + result.delivered[1:]
        self.assertEqual(delivered_in_order, names)                    # du plus ancien au plus récent

    def test_headers_token_and_fingerprint(self):
        self.queue(1)
        send_pending(self.config)
        request = FakeNester.received[0]
        self.assertEqual(request["headers"]["authorization"], f"Bearer {TOKEN}")
        self.assertEqual(request["headers"]["x-report-sha256"], hashlib.sha256(request["body"]).hexdigest())
        self.assertEqual(request["headers"]["content-type"], "application/json")
        self.assertEqual(request["path"], "/api/v1/reports")

    def test_400_and_413_go_to_rejected_and_sending_continues(self):
        names = self.queue(3)
        FakeNester.answers = [400, 413, 201]
        result = send_pending(self.config)
        self.assertEqual(len(result.rejected), 2)
        self.assertEqual(sorted(p.name for p in (self.base / "reports" / "rejected").iterdir()), names[:2])
        self.assertEqual(self.outbox(), [])

    def test_401_403_stop_and_keep_the_whole_queue(self):
        for code in (401, 403):
            with self.subTest(code=code):
                for path in (self.base / "reports" / "outbox").glob("*"):
                    path.unlink()
                names = self.queue(3)
                FakeNester.answers = [code]
                result = send_pending(self.config)
                self.assertTrue(result.needs_action)
                self.assertEqual(result.remaining, 3)
                self.assertEqual(self.outbox(), names)                 # contrat v1.1
                self.assertEqual(list((self.base / "reports" / "rejected").iterdir()), [])

    def test_5xx_stops_without_alert(self):
        self.queue(2)
        FakeNester.answers = [503]
        result = send_pending(self.config)
        self.assertFalse(result.needs_action)
        self.assertEqual(result.remaining, 2)

    def test_redirect_is_never_followed(self):
        self.queue(1)
        FakeNester.answers = [302]
        result = send_pending(self.config)
        self.assertTrue(result.needs_action)
        self.assertIn("302", result.stopped)
        self.assertEqual(len(FakeNester.received), 1)                  # aucune seconde requête

    def test_unknown_certificate_is_refused(self):
        self.queue(1)
        config = make_config(self.base, ca_bundle=self.other_cert, nester_url=self.config.nester_url)
        result = send_pending(config)
        self.assertTrue(result.needs_action)
        self.assertIn("Certificat", result.stopped)
        self.assertEqual(FakeNester.received, [])                      # rien n'est parti
        self.assertEqual(len(self.outbox()), 1)

    def test_token_never_logged(self):
        self.queue(1)
        FakeNester.answers = [401]
        send_pending(self.config)
        self.assertNotIn(TOKEN, (self.base / "logs" / "harvester.log").read_text(encoding="utf-8"))

    def test_unreachable_nester_keeps_queue_without_alert(self):
        self.queue(2)
        config = make_config(self.base, ca_bundle=self.cert, nester_url="https://127.0.0.1:1/api/v1/reports")
        result = send_pending(config)
        self.assertFalse(result.needs_action)
        self.assertEqual(result.remaining, 2)


if __name__ == "__main__":
    unittest.main()
