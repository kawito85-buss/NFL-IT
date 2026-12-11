"""Tests de la journalisation JSON (H-09)."""

import io
import json
import logging
import unittest
from contextlib import redirect_stderr
from pathlib import Path

from support import TOKEN, HarvesterTestCase

from log import log_event, setup_logging


class LogTests(HarvesterTestCase):
    def test_one_json_line_per_event_with_base_fields(self):
        log_event(logging.INFO, "scan_finished", "Découverte terminée", hosts_found=3)
        entry = self.log_lines()[-1]
        self.assertEqual(entry["event"], "scan_finished")
        self.assertEqual(entry["level"], "INFO")
        self.assertEqual(entry["probe_id"], "harvester-sea-01")
        self.assertEqual(entry["hosts_found"], 3)
        self.assertRegex(entry["time"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")

    def test_base_fields_are_never_overwritten(self):
        log_event(logging.INFO, "test", "message", probe_id="autre", time="hier")
        entry = self.log_lines()[-1]
        self.assertEqual(entry["probe_id"], "harvester-sea-01")
        self.assertNotEqual(entry["time"], "hier")

    def test_token_is_always_masked(self):
        log_event(logging.ERROR, "send_stopped", f"Échec avec Bearer {TOKEN}", detail=TOKEN)
        text = (self.base / "logs" / "harvester.log").read_text(encoding="utf-8")
        self.assertNotIn(TOKEN, text)
        self.assertIn("***", text)

    def test_falls_back_to_stderr_when_folder_is_missing(self):
        stream = io.StringIO()
        with redirect_stderr(stream):
            setup_logging(Path(self.base / "absent"), "harvester-sea-01")
        lines = [json.loads(line) for line in stream.getvalue().splitlines()]
        self.assertEqual(lines[0]["event"], "log_file_unavailable")


if __name__ == "__main__":
    unittest.main()
