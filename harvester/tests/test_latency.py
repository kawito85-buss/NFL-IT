"""Tests de la mesure de latence WAN (H-06). Aucun ping n'est envoyé : icmplib est simulé."""

import unittest
from pathlib import Path
from types import SimpleNamespace

from support import make_config

from icmplib.exceptions import ICMPLibError, NameLookupError, SocketPermissionError

from latency import measure_latency


def fake_pinger(received=5, loss=0.0, avg=12.345, low=10.0, high=15.0, raises=None):
    def pinger(target, count, interval, timeout, privileged):
        assert privileged is False                      # jamais de ping privilégié (H-06)
        if raises:
            raise raises
        return SimpleNamespace(packets_received=received, packet_loss=loss,
                               avg_rtt=avg, min_rtt=low, max_rtt=high)
    return pinger


class LatencyTests(unittest.TestCase):
    def setUp(self):
        self.config = make_config(Path("/tmp"))

    def test_normal_measure(self):
        result = measure_latency(self.config, pinger=fake_pinger(loss=0.2))
        block = result.to_contract()
        self.assertEqual((block["avg_ms"], block["min_ms"], block["max_ms"]), (12.35, 10.0, 15.0))
        self.assertEqual(block["loss_pct"], 20.0)        # fraction 0–1 convertie en %
        self.assertEqual(block["samples"], 5)
        self.assertNotIn("error", block)                 # champ interdit par le schéma

    def test_no_answer_is_not_zero_latency(self):
        result = measure_latency(self.config, pinger=fake_pinger(received=0, loss=1.0, avg=0.0))
        self.assertIsNone(result.avg_ms)
        self.assertEqual(result.loss_pct, 100.0)
        self.assertIn("Aucune réponse", result.error)

    def test_errors_never_raise(self):
        cases = [(SocketPermissionError(False), "ping_group_range"),
                 (NameLookupError("cible.invalide"), "introuvable"),
                 (ICMPLibError("autre"), "Erreur de mesure"),
                 (OSError("réseau"), "Erreur de mesure")]
        for error, expected in cases:
            with self.subTest(error=type(error).__name__):
                result = measure_latency(self.config, pinger=fake_pinger(raises=error))
                self.assertIsNone(result.avg_ms)
                self.assertEqual(result.loss_pct, 100.0)
                self.assertIn(expected, result.error)


if __name__ == "__main__":
    unittest.main()
