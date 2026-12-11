"""Tests du tableau de bord local et de la commande seahawks-status (H-10)."""
import json
import logging
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from support import BIN_DIR, make_config, make_report

import dashboard
import report as report_module
from log import setup_logging

STATUS_CMD = BIN_DIR / 'seahawks-status'


class DashboardTests(unittest.TestCase):
    def setUp(self):
        os.umask(0o027)
        self.base = Path(tempfile.mkdtemp())
        for sub in ('reports/outbox', 'reports/rejected', 'logs', 'www'):
            (self.base / sub).mkdir(parents=True)
        setup_logging(self.base / 'logs', 'harvester-sea-01')
        self.config = make_config(self.base)

    def tearDown(self):
        for handler in logging.getLogger('seahawks').handlers:
            handler.close()
        shutil.rmtree(self.base)

    def events(self):
        path = self.base / 'logs' / 'harvester.log'
        return [json.loads(l)['event'] for l in path.read_text().splitlines()] if path.exists() else []

    def write_report(self, rep, outbox=True):
        data = report_module.serialize(rep)
        name = f"report_harvester-sea-01_{rep['generated_at'].replace('-', '').replace(':', '')}.json"
        (self.base / 'reports' / name).write_bytes(data)
        (self.base / 'reports' / 'latest.json').write_bytes(data)
        if outbox:
            (self.base / 'reports' / 'outbox' / name).write_bytes(data)
        return name

    def status(self):
        return json.loads((self.base / 'www' / 'status.json').read_text())

    def test_no_collection_yet(self):
        self.assertEqual(dashboard.write_dashboard(self.config), 'ok')
        self.assertIn('Aucune collecte', (self.base / 'www' / 'index.html').read_text())
        self.assertIsNone(self.status()['last_collection'])

    def test_from_database_with_rights_and_no_secret(self):
        rep = make_report()
        name = self.write_report(rep)
        self.assertEqual(report_module.save_to_database(self.config, rep, name, 'a' * 64), 'ok')
        self.assertEqual(dashboard.write_dashboard(self.config), 'ok')
        status = self.status()
        self.assertEqual(status['source'], 'base')
        self.assertEqual(status['sending']['pending'], 1)
        self.assertEqual(status['stale_after_minutes'], 30)
        self.assertEqual(status['last_collection']['open_ports_total'], 2)
        for name in ('index.html', 'status.json'):
            path = self.base / 'www' / name
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)
            text = path.read_text()
            self.assertNotIn(self.config.nester_token, text)
            self.assertNotIn(self.config.nester_url, text)
        self.assertIn('dashboard_written', self.events())

    def test_fallback_when_database_corrupted(self):
        self.write_report(make_report())
        (self.base / 'data').mkdir()
        self.config.database_path.write_bytes(b'pas une base' * 200)
        self.assertEqual(dashboard.write_dashboard(self.config), 'ok')
        self.assertEqual(self.status()['source'], 'latest.json')
        self.assertIn('Base de données locale indisponible', (self.base / 'www' / 'index.html').read_text())

    def test_missing_www_is_not_fatal(self):
        shutil.rmtree(self.base / 'www')
        self.assertEqual(dashboard.write_dashboard(self.config), 'error')
        self.assertIn('dashboard_error', self.events())
        self.assertFalse((self.base / 'www').exists())

    def test_escaping(self):
        rep = make_report()
        rep['scan']['hosts'][0]['hostname'] = '<script>alert(1)</script>'
        rep['probe']['hostname'] = '"><img src=x onerror=alert(1)>'
        name = self.write_report(rep)
        report_module.save_to_database(self.config, rep, name, 'b' * 64)
        dashboard.write_dashboard(self.config)
        page = (self.base / 'www' / 'index.html').read_text()
        self.assertNotIn('<script>alert', page)
        self.assertNotIn('<img src=x', page)
        self.assertEqual(page.count('<script>'), 1)

    def test_csp_hashes_match_inline_blocks(self):
        dashboard.write_dashboard(self.config)
        page = (self.base / 'www' / 'index.html').read_text()
        style = re.search(r'<style>(.*?)</style>', page, re.S).group(1)
        script = re.search(r'<script>(.*?)</script>', page, re.S).group(1)
        self.assertIn(dashboard._csp_hash(style).strip("'"), page)
        self.assertIn(dashboard._csp_hash(script).strip("'"), page)
        self.assertIn("default-src &#x27;none&#x27;", page)
        self.assertNotIn('http://', page.replace('http-equiv', ''))
        self.assertNotIn('https://', page)


class StatusCommandTests(unittest.TestCase):
    def run_status(self, content):
        path = Path(tempfile.mkdtemp()) / 'status.json'
        if content is not None:
            path.write_text(content if isinstance(content, str) else json.dumps(content))
        result = subprocess.run([sys.executable, str(STATUS_CMD), '--fichier', str(path)],
                                capture_output=True, text=True)
        return result.returncode, result.stdout

    def base_status(self, **changes):
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        status = {'format': 1, 'stale_after_minutes': 30, 'source': 'base',
                  'sending': {'pending': 0, 'last_delivery_at': now},
                  'probe': {'probe_id': 'harvester-sea-01', 'hostname': 'vm', 'ip': '10.0.0.2', 'version': '0.4.0'},
                  'last_collection': {'generated_at': now, 'report_id': 'x', 'sha256': 'a' * 64,
                                      'network': '10.0.0.0/24', 'scan_status': 'success', 'hosts_found': 3,
                                      'open_ports_total': 2, 'scan_error': None,
                                      'latency': {'target': '9.9.9.9', 'avg_ms': 12.5, 'loss_pct': 0}}}
        for key, value in changes.items():
            section, _, field = key.partition('__')
            if field:
                status[section][field] = value
            else:
                status[section] = value
        return status

    def test_ok(self):
        code, out = self.run_status(self.base_status())
        self.assertEqual(code, 0)
        self.assertIn('Verdict : OK', out)

    def test_stale_and_pending(self):
        status = self.base_status(sending__pending=4)
        status['last_collection']['generated_at'] = '2026-01-01T00:00:00Z'
        code, out = self.run_status(status)
        self.assertEqual(code, 1)
        self.assertIn('données anciennes', out)
        self.assertIn('4 rapport(s)', out)

    def test_scan_failed(self):
        status = self.base_status()
        status['last_collection']['scan_status'] = 'failed'
        code, out = self.run_status(status)
        self.assertEqual(code, 1)

    def test_no_collection(self):
        self.assertEqual(self.run_status(self.base_status(last_collection=None))[0], 1)

    def test_missing_and_broken(self):
        self.assertEqual(self.run_status(None)[0], 2)
        self.assertEqual(self.run_status('{ abîmé')[0], 2)


if __name__ == '__main__':
    unittest.main()
