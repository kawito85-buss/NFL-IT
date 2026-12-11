"""Tests de la découverte des hôtes et du scan des ports (H-04, H-05).

nmap n'est jamais lancé : un faux scanner reproduit les réponses de python-nmap."""

import unittest
from pathlib import Path

from support import make_config

import nmap

from discovery import DISCOVERY_PORTS, discover_hosts, nmap_arguments


class FakeHost(dict):
    def __init__(self, state="up", hostname="", ports=None):
        super().__init__()
        self._state, self._hostname = state, hostname
        if ports is not None:
            self["tcp"] = {port: {"state": state_} for port, state_ in ports.items()}

    def state(self):
        return self._state

    def hostname(self):
        return self._hostname


class FakeScanner:
    def __init__(self, hosts=None, errors=None, raises=None):
        self.hosts, self.errors, self.raises, self.calls = hosts or {}, errors, raises, []

    def scan(self, hosts, arguments, timeout):
        self.calls.append((hosts, arguments, timeout))
        if self.raises:
            raise self.raises

    def all_hosts(self):
        return list(self.hosts)

    def __getitem__(self, ip):
        return self.hosts[ip]

    def scaninfo(self):
        return {"error": self.errors} if self.errors else {}


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.config = make_config(Path("/tmp"))

    def test_arguments_unprivileged_and_without_open_filter(self):
        arguments = nmap_arguments(100)
        self.assertIn("--unprivileged", arguments)     # pas de root (H-13)
        self.assertIn("-sT", arguments)                # scan connect, sans privilège (H-05)
        self.assertIn("--top-ports 100", arguments)
        self.assertNotIn("--open", arguments)           # garderait pas les hôtes sans port ouvert
        self.assertIn("-PS" + ",".join(map(str, DISCOVERY_PORTS)), arguments)

    def test_hosts_sorted_open_ports_only_down_hosts_skipped(self):
        scanner = FakeScanner(hosts={
            "172.16.160.10": FakeHost(ports={8080: "open", 22: "open", 23: "closed", 25: "filtered"}),
            "172.16.160.2": FakeHost(hostname="routeur.lab", ports={53: "open"}),
            "172.16.160.9": FakeHost(state="down"),
            "172.16.160.14": FakeHost(ports=None),     # actif, aucun port ouvert : gardé
        })
        result = discover_hosts(self.config, scanner=scanner)
        self.assertEqual(result.status, "success")
        self.assertEqual([h["ip"] for h in result.hosts],
                         ["172.16.160.2", "172.16.160.10", "172.16.160.14"])   # tri numérique
        self.assertEqual(result.hosts[1]["open_ports"], [22, 8080])
        self.assertIsNone(result.hosts[1]["hostname"])                          # pas de nom : null
        self.assertEqual(result.hosts[0]["hostname"], "routeur.lab")
        self.assertEqual(result.to_contract()["hosts_found"], 3)
        self.assertEqual(scanner.calls[0][0], "172.16.160.0/24")

    def test_timeout_and_nmap_error_give_failed(self):
        for error in (nmap.PortScannerTimeout("trop long"), nmap.PortScannerError("nmap absent")):
            with self.subTest(error=type(error).__name__):
                result = discover_hosts(self.config, scanner=FakeScanner(raises=error))
                self.assertEqual(result.status, "failed")
                self.assertTrue(result.error)
                self.assertEqual(result.hosts, [])

    def test_errors_with_results_give_partial(self):
        scanner = FakeScanner(hosts={"172.16.160.1": FakeHost(ports={22: "open"})},
                              errors=["Avertissement de nmap"])
        result = discover_hosts(self.config, scanner=scanner)
        self.assertEqual(result.status, "partial")
        self.assertIn("Avertissement", result.error)


if __name__ == "__main__":
    unittest.main()
