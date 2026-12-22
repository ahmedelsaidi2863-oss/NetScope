
import unittest
from unittest.mock import patch

from app.discovery.discovery_manager import DiscoveryManager


class TestDiscoveryManager(unittest.TestCase):

    def setUp(self):
        self.manager = DiscoveryManager()

    def test_reject_public_network(self):
        with self.assertRaises(ValueError):
            self.manager.discover("8.8.8.0/24")

    def test_reject_large_network(self):
        with self.assertRaises(ValueError):
            self.manager.discover("192.168.0.0/23")

    def test_reject_invalid_method(self):
        with self.assertRaises(ValueError):
            self.manager.discover(
                "192.168.246.0/24",
                "INVALID"
            )

    def test_reject_ipv6(self):
        with self.assertRaises(ValueError):
            self.manager.discover("2001:db8::/64")

    @patch(
        "app.discovery.discovery_manager.resolve_hostname",
        return_value="test-host"
    )
    @patch(
        "app.discovery.discovery_manager.DiscoveryManager._run_arp_helper"
    )
    def test_arp_results(self, mock_arp, mock_hostname):

        mock_arp.return_value = [{
            "ip": "192.168.246.136",
            "mac": "00:11:22:33:44:55",
            "method": "ARP",
            "status": "UP"
        }]

        results = self.manager.discover(
            "192.168.246.136/32",
            method="ARP"
        )

        self.assertEqual(len(results), 1)
        self.assertEqual(
            results[0]["ip"],
            "192.168.246.136"
        )
        self.assertEqual(
            results[0]["hostname"],
            "test-host"
        )

        mock_arp.assert_called_once_with(
            "192.168.246.136/32",
            interface=None
        )


if __name__ == "__main__":
    unittest.main()
