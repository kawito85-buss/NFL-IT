"""Tests de la base SQLite locale (H-17)."""
import json
import logging
import os
import sqlite3
import stat
import tempfile
import unittest
from pathlib import Path

from support import make_config, make_report

import database
import report as report_module
from log import setup_logging



class DatabaseTests(unittest.TestCase):
    def setUp(self):
        os.umask(0o027)
        self.tmp = Path(tempfile.mkdtemp())
        self.db_path = self.tmp / "data" / "harvester.sqlite3"

    def open(self, **kwargs):
        connection, created, imported = database.open_database(self.db_path, **kwargs)
        self.addCleanup(connection.close)
        return connection, (created, imported)

    def test_creation_rights_and_schema(self):
        connection, info = self.open()
        self.assertEqual(info, (True, 0))
        self.assertEqual(stat.S_IMODE(self.db_path.stat().st_mode), 0o640)
        self.assertEqual(stat.S_IMODE(self.db_path.parent.stat().st_mode), 0o750)
        self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 1)
        self.assertEqual(connection.execute("PRAGMA foreign_keys").fetchone()[0], 1)
        self.assertEqual(connection.execute("PRAGMA journal_mode").fetchone()[0], "delete")
        tables = {row[0] for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertEqual(tables, {"collections", "hosts", "open_ports"})

    def test_record_and_duplicate(self):
        connection, _ = self.open()
        rep = make_report()
        self.assertTrue(database.record_report(connection, rep, "report_a.json", "a" * 64))
        self.assertFalse(database.record_report(connection, rep, "report_a.json", "a" * 64))
        counts = database.summary(connection)["rows"]
        self.assertEqual(counts, {"collections": 1, "hosts": 2, "open_ports": 2})
        row = database.latest_collection(connection)
        self.assertEqual((row["send_status"], row["latency_avg_ms"], row["hosts_found"]),
                         ("en_attente", 12.3, 2))

    def test_null_values_kept(self):
        connection, _ = self.open()
        rep = make_report(scan__status="failed", scan__hosts_found=0, scan__hosts=[],
                          scan__error="nmap introuvable", wan_latency__avg_ms=None,
                          wan_latency__min_ms=None, wan_latency__max_ms=None,
                          wan_latency__loss_pct=100.0)
        database.record_report(connection, rep, "report_b.json", "b" * 64)
        row = database.latest_collection(connection)
        self.assertIsNone(row["latency_avg_ms"])
        self.assertEqual(row["scan_error"], "nmap introuvable")

    def test_sql_injection_stored_as_text(self):
        connection, _ = self.open()
        evil = "x'); DROP TABLE hosts; --"
        rep = make_report()
        rep["scan"]["hosts"][0]["hostname"] = evil
        database.record_report(connection, rep, "report_c.json", "c" * 64)
        stored = connection.execute("SELECT hostname FROM hosts WHERE ip='172.16.160.1'").fetchone()[0]
        self.assertEqual(stored, evil)
        self.assertEqual(database.summary(connection)["rows"]["hosts"], 2)

    def test_check_constraint_rolls_back_everything(self):
        connection, _ = self.open()
        rep = make_report()
        rep["scan"]["hosts"][0]["open_ports"] = [22, 70000]
        with self.assertRaises(sqlite3.IntegrityError):
            database.record_report(connection, rep, "report_d.json", "d" * 64)
        self.assertEqual(database.summary(connection)["rows"],
                         {"collections": 0, "hosts": 0, "open_ports": 0})

    def test_strict_types(self):
        connection, _ = self.open()
        rep = make_report(scan__hosts_found="deux")
        with self.assertRaises(sqlite3.IntegrityError):
            database.record_report(connection, rep, "report_e.json", "e" * 64)

    def test_send_status_and_cascade(self):
        connection, _ = self.open()
        rep = make_report()
        database.record_report(connection, rep, "report_f.json", "f" * 64)
        self.assertTrue(database.set_send_status(connection, "report_f.json", database.SENT))
        self.assertFalse(database.set_send_status(connection, "absent.json", database.SENT))
        row = database.latest_collection(connection)
        self.assertEqual(row["send_status"], "envoye")
        self.assertRegex(row["sent_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        sent_at = row["sent_at"]
        self.assertFalse(database.set_send_status(connection, "report_f.json", database.DUPLICATE))
        row = database.latest_collection(connection)
        self.assertEqual((row["send_status"], row["sent_at"]), ("envoye", sent_at))
        with self.assertRaises(sqlite3.IntegrityError):
            database.set_send_status(connection, "report_f.json", "perdu")
        with connection:
            connection.execute("DELETE FROM collections")
        self.assertEqual(database.summary(connection)["rows"],
                         {"collections": 0, "hosts": 0, "open_ports": 0})

    def test_readonly_cannot_write(self):
        connection, _ = self.open()
        database.record_report(connection, make_report(), "report_g.json", "g" * 64)
        reader = database.connect(self.db_path, readonly=True)
        self.addCleanup(reader.close)
        self.assertEqual(database.summary(reader)["rows"]["collections"], 1)
        with self.assertRaises(sqlite3.OperationalError):
            reader.execute("DELETE FROM collections")

    def test_readonly_never_creates(self):
        with self.assertRaises(sqlite3.OperationalError):
            database.connect(self.tmp / "absent.sqlite3", readonly=True)
        self.assertFalse((self.tmp / "absent.sqlite3").exists())

    def test_newer_schema_refused(self):
        connection, _ = self.open()
        connection.execute("PRAGMA user_version = 9")
        connection.close()
        with self.assertRaises(database.DatabaseError):
            database.open_database(self.db_path)

    def test_import_history(self):
        reports = self.tmp / "reports"
        (reports / "outbox").mkdir(parents=True)
        (reports / "rejected").mkdir()
        files = {}
        for name in ("report_p_1.json", "report_p_2.json", "report_p_3.json"):
            data = report_module.serialize(make_report())
            (reports / name).write_bytes(data)
            files[name] = data
        (reports / "outbox" / "report_p_2.json").write_bytes(files["report_p_2.json"])
        (reports / "rejected" / "report_p_3.json").write_bytes(files["report_p_3.json"])
        (reports / "report_p_4.json").write_text("{ pas du json")
        (reports / "report_p_5.json").write_bytes(
            report_module.serialize(make_report(probe__version="0.3.0-dev")))
        (reports / "latest.json").write_bytes(files["report_p_1.json"])

        connection, info = self.open(reports_dir=reports,
                                     validate=report_module.validation_errors)
        self.assertEqual(info, (True, 3))
        statuses = dict(connection.execute("SELECT report_file, send_status FROM collections"))
        self.assertEqual(statuses, {"report_p_1.json": "inconnu",
                                    "report_p_2.json": "en_attente",
                                    "report_p_3.json": "refuse"})
        connection.close()
        # Réouverture : rien à rattraper
        again, created, imported = database.open_database(
            self.db_path, reports_dir=reports, validate=report_module.validation_errors)
        self.assertEqual((created, imported), (False, 0))
        again.close()
        # Rapport écrit pendant une panne de la base : rattrapé à l'ouverture suivante
        data = report_module.serialize(make_report())
        (reports / "report_p_6.json").write_bytes(data)
        (reports / "outbox" / "report_p_6.json").write_bytes(data)
        again, created, imported = database.open_database(
            self.db_path, reports_dir=reports, validate=report_module.validation_errors)
        self.addCleanup(again.close)
        self.assertEqual((created, imported), (False, 1))
        status = again.execute("SELECT send_status FROM collections "
                               "WHERE report_file='report_p_6.json'").fetchone()[0]
        self.assertEqual(status, "en_attente")


class SaveToDatabaseTests(unittest.TestCase):
    """save_to_database (report.py) : jamais d'exception, database_error journalisé."""

    def setUp(self):
        os.umask(0o027)
        self.base = Path(tempfile.mkdtemp())
        (self.base / "reports").mkdir()
        (self.base / "logs").mkdir()
        setup_logging(self.base / "logs", "harvester-sea-01")
        self.config = make_config(self.base)

    def tearDown(self):
        for handler in logging.getLogger("seahawks").handlers:
            handler.close()

    def events(self):
        lines = (self.base / "logs" / "harvester.log").read_text().splitlines()
        return [json.loads(line)["event"] for line in lines]

    def test_ok_then_duplicate(self):
        rep = make_report()
        self.assertEqual(report_module.save_to_database(self.config, rep, "r.json", "a" * 64), "ok")
        self.assertEqual(report_module.save_to_database(self.config, rep, "r.json", "a" * 64),
                         "duplicate")
        self.assertIn("database_created", self.events())

    def test_unwritable_database_is_not_fatal(self):
        (self.base / "data").write_text("un fichier à la place du dossier")
        result = report_module.save_to_database(self.config, make_report(), "r.json", "a" * 64)
        self.assertEqual(result, "error")
        self.assertIn("database_error", self.events())

    def test_corrupted_database_is_not_fatal(self):
        (self.base / "data").mkdir()
        self.config.database_path.write_bytes(b"ceci n'est pas une base SQLite" * 100)
        result = report_module.save_to_database(self.config, make_report(), "r.json", "a" * 64)
        self.assertEqual(result, "error")
        self.assertIn("database_error", self.events())


if __name__ == "__main__":
    unittest.main()
