"""Tests du module de configuration (H-03)."""

import os
import tempfile
import unittest
from pathlib import Path

from support import HARVESTER_DIR, TOKEN

from config import ConfigError, load_config

EXAMPLE = (HARVESTER_DIR / "config" / ".env.example").read_text(encoding="utf-8")


class ConfigTests(unittest.TestCase):
    def env(self, mode=0o600, **overrides) -> Path:
        """.env de test, construit à partir de .env.example avec un token valide."""
        lines = []
        for line in EXAMPLE.splitlines():
            key = line.split("=", 1)[0]
            if key in overrides:
                line = f"{key}={overrides.pop(key)}"
            elif key == "SEAHAWKS_NESTER_TOKEN":
                line = f"SEAHAWKS_NESTER_TOKEN={TOKEN}"
            lines.append(line)
        lines += [f"{key}={value}" for key, value in overrides.items()]
        path = Path(tempfile.mkdtemp()) / ".env"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.chmod(path, mode)
        return path

    def test_example_is_valid_once_token_is_set(self):
        config = load_config(self.env())
        self.assertEqual(config.interval_minutes, 15)
        self.assertEqual(config.top_ports, 100)
        self.assertEqual(config.base_dir, Path("/opt/seahawks"))

    def test_token_never_shown(self):
        config = load_config(self.env())
        self.assertNotIn(TOKEN, repr(config))

    def test_file_readable_by_others_is_refused(self):
        with self.assertRaisesRegex(ConfigError, "attendu 600"):
            load_config(self.env(mode=0o644))

    def test_missing_file(self):
        with self.assertRaisesRegex(ConfigError, "introuvable"):
            load_config(Path(tempfile.mkdtemp()) / "absent.env")

    def test_invalid_values_are_refused(self):
        cases = {
            "SEAHAWKS_PROBE_ID": ["Sonde_01", "ab"],                        # motif du contrat
            "SEAHAWKS_SCAN_NETWORK": ["8.8.8.0/24", "10.0.0.0/16",         # public, trop large
                                      "172.16.160.5/24", "fd00::/120", "abc"],
            "SEAHAWKS_LATENCY_TARGET": ["-oX /tmp/x", "a b"],              # injection d'option
            "SEAHAWKS_NESTER_URL": ["http://nester/api", "https://"],      # HTTPS obligatoire
            "SEAHAWKS_NESTER_TOKEN": ["court"],                             # 32 caractères minimum
            "SEAHAWKS_TOP_PORTS": ["0", "1001", "cent"],
            "SEAHAWKS_INTERVAL_MINUTES": ["0", "1441"],
        }
        for key, values in cases.items():
            for value in values:
                with self.subTest(key=key, value=value):
                    with self.assertRaises(ConfigError):
                        load_config(self.env(**{key: value}))

    def test_missing_required_value(self):
        with self.assertRaisesRegex(ConfigError, "SEAHAWKS_NESTER_TOKEN"):
            load_config(self.env(SEAHAWKS_NESTER_TOKEN=""))

    def test_malformed_line(self):
        path = self.env()
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("ligne sans signe égal\n")
        with self.assertRaisesRegex(ConfigError, "CLE=valeur"):
            load_config(path)


if __name__ == "__main__":
    unittest.main()
