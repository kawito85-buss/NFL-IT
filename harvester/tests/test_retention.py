"""Tests de la rétention de l'historique et du paramètre SEAHAWKS_RETENTION_DAYS (H-14)."""
import json
import logging
import os
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from support import HARVESTER_DIR, make_config, make_report

import config as config_module
import report as report_module
import retention
from log import setup_logging

NOW = datetime(2026, 12, 11, 12, 0, 0, tzinfo=timezone.utc)


class RetentionTests(unittest.TestCase):
    def setUp(self):
        os.umask(0o027)
        self.base = Path(tempfile.mkdtemp())
        for sub in ('reports/outbox', 'reports/rejected', 'logs'):
            (self.base / sub).mkdir(parents=True)
        setup_logging(self.base / 'logs', 'harvester-sea-01')
        self.config = make_config(self.base)

    def tearDown(self):
        for handler in logging.getLogger('seahawks').handlers:
            handler.close()
        shutil.rmtree(self.base)

    def add(self, days_ago, outbox=False, rejected=False, status='envoye'):
        moment = NOW - timedelta(days=days_ago)
        rep = make_report(generated_at=moment.strftime('%Y-%m-%dT%H:%M:%SZ'))
        name = f"report_harvester-sea-01_{moment.strftime('%Y%m%dT%H%M%SZ')}.json"
        data = report_module.serialize(rep)
        (self.base / 'reports' / name).write_bytes(data)
        if outbox:
            (self.base / 'reports' / 'outbox' / name).write_bytes(data)
        if rejected:
            (self.base / 'reports' / 'rejected' / name).write_bytes(data)
        report_module.save_to_database(self.config, rep, name, 'a' * 64)
        if status != 'en_attente':
            from database import connect
            c = connect(self.config.database_path)
            with c:
                c.execute('UPDATE collections SET send_status=? WHERE report_file=?', (status, name))
            c.close()
        return name

    def names(self, sub=''):
        return sorted(p.name for p in (self.base / 'reports' / sub).glob('report_*.json'))

    def rows(self):
        from database import connect
        c = connect(self.config.database_path, readonly=True)
        try:
            return {r[0]: r[1] for r in c.execute('SELECT report_file, send_status FROM collections')}, \
                   c.execute('SELECT count(*) FROM hosts').fetchone()[0]
        finally:
            c.close()

    def test_old_delivered_reports_are_purged(self):
        recent = self.add(2)
        old = self.add(45)
        result = retention.apply_retention(self.config, now=NOW)
        self.assertEqual((result['files'], result['rows'], result['status']), (1, 1, 'ok'))
        self.assertEqual(self.names(), [recent])
        rows, hosts = self.rows()
        self.assertEqual(list(rows), [recent])
        self.assertEqual(hosts, 2)  # cascade : les hôtes du rapport purgé sont partis
        self.assertNotIn(old, rows)

    def test_undelivered_reports_are_never_purged(self):
        pending = self.add(90, outbox=True, status='en_attente')
        result = retention.apply_retention(self.config, now=NOW)
        self.assertEqual((result['files'], result['rows']), (0, 0))
        self.assertEqual(self.names(), [pending])
        self.assertEqual(self.names('outbox'), [pending])
        self.assertIn(pending, self.rows()[0])

    def test_rejected_purged_and_latest_kept(self):
        old = self.add(40, rejected=True, status='refuse')
        (self.base / 'reports' / 'latest.json').write_text('{}')
        retention.apply_retention(self.config, now=NOW)
        self.assertEqual(self.names('rejected'), [])
        self.assertNotIn(old, self.names())
        self.assertTrue((self.base / 'reports' / 'latest.json').exists())

    def test_boundary_and_no_log_when_nothing_to_do(self):
        kept = self.add(29)
        result = retention.apply_retention(self.config, now=NOW)
        self.assertEqual((result['files'], result['rows']), (0, 0))
        self.assertEqual(self.names(), [kept])
        events = [json.loads(l)['event'] for l in (self.base / 'logs' / 'harvester.log').read_text().splitlines()]
        self.assertNotIn('retention_done', events)

    def test_resync_does_not_bring_back_purged_reports(self):
        self.add(45)
        retention.apply_retention(self.config, now=NOW)
        from database import open_database
        connection, created, imported = open_database(self.config.database_path, self.config.reports_dir,
                                                      report_module.validation_errors)
        connection.close()
        self.assertEqual(imported, 0)

    def test_error_is_not_fatal(self):
        self.add(45)
        self.config.database_path.write_bytes(b'abime' * 500)
        result = retention.apply_retention(self.config, now=NOW)
        self.assertEqual(result['status'], 'error')
        events = [json.loads(l)['event'] for l in (self.base / 'logs' / 'harvester.log').read_text().splitlines()]
        self.assertIn('retention_error', events)

    def test_filename_time_and_mtime_fallback(self):
        path = self.base / 'reports' / 'report_x_20261101T080000Z.json'
        path.write_text('{}')
        self.assertEqual(retention.report_time(path), datetime(2026, 11, 1, 8, 0, tzinfo=timezone.utc))
        other = self.base / 'reports' / 'report_sans_date.json'
        other.write_text('{}')
        self.assertLess(abs((retention.report_time(other) - datetime.now(timezone.utc)).total_seconds()), 60)


class ConfigTests(unittest.TestCase):
    def write_env(self, extra=''):
        directory = Path(tempfile.mkdtemp())
        env = directory / '.env'
        src = (HARVESTER_DIR / 'config' / '.env.example').read_text()
        src = src.replace('SEAHAWKS_NESTER_TOKEN=', 'SEAHAWKS_NESTER_TOKEN=' + 'x' * 40)
        src = src.replace('SEAHAWKS_RETENTION_DAYS=30\n', '')
        env.write_text(src + extra)
        os.chmod(env, 0o600)
        return env

    def test_default_when_absent(self):
        self.assertEqual(config_module.load_config(self.write_env()).retention_days, 30)

    def test_value_and_bounds(self):
        self.assertEqual(config_module.load_config(self.write_env('SEAHAWKS_RETENTION_DAYS=90\n')).retention_days, 90)
        with self.assertRaises(config_module.ConfigError):
            config_module.load_config(self.write_env('SEAHAWKS_RETENTION_DAYS=0\n'))
        with self.assertRaises(config_module.ConfigError):
            config_module.load_config(self.write_env('SEAHAWKS_RETENTION_DAYS=abc\n'))


if __name__ == '__main__':
    unittest.main()
