import unittest
from datetime import datetime, timedelta, timezone

from nester.src.services.probe_status import (
    DEFAULT_COLLECTION_INTERVAL_MINUTES,
    get_probe_status,
)


class ProbeStatusTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 12, 9, 20, 0, tzinfo=timezone.utc)

    def test_is_connected_at_exactly_twice_the_collection_interval(self) -> None:
        timeout = 2 * DEFAULT_COLLECTION_INTERVAL_MINUTES
        last_contact = (self.now - timedelta(minutes=timeout)).isoformat()

        self.assertEqual(get_probe_status(last_contact, now=self.now), "connected")

    def test_is_disconnected_when_contact_is_older_than_timeout(self) -> None:
        timeout = 2 * DEFAULT_COLLECTION_INTERVAL_MINUTES
        last_contact = (self.now - timedelta(minutes=timeout, seconds=1)).isoformat()

        self.assertEqual(get_probe_status(last_contact, now=self.now), "disconnected")

    def test_is_disconnected_without_a_last_contact(self) -> None:
        self.assertEqual(get_probe_status(None, now=self.now), "disconnected")

    def test_uses_the_configured_collection_interval(self) -> None:
        last_contact = (self.now - timedelta(minutes=10)).isoformat()

        self.assertEqual(
            get_probe_status(
                last_contact,
                now=self.now,
                collection_interval_minutes=5,
            ),
            "connected",
        )

    def test_rejects_timestamps_without_a_timezone(self) -> None:
        with self.assertRaises(ValueError):
            get_probe_status("2026-12-09T19:30:00", now=self.now)


if __name__ == "__main__":
    unittest.main()
