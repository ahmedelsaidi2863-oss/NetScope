
from unittest.mock import patch

import pytest

from app.core.scope import ScopeValidationError
from app.scanning import UDPScanner


def test_reject_public_target():
    scanner = UDPScanner()

    with pytest.raises(ScopeValidationError):
        scanner.scan("8.8.8.8", [53])


def test_reject_invalid_port():
    scanner = UDPScanner()

    with pytest.raises(ValueError):
        scanner.scan("192.168.246.136", [70000])


def test_reject_empty_ports():
    scanner = UDPScanner()

    with pytest.raises(ValueError):
        scanner.scan("192.168.246.136", [])


def test_scan_returns_sorted_results():
    scanner = UDPScanner(max_workers=2)

    fake_results = {
        53: {
            "ip": "192.168.246.136",
            "port": 53,
            "protocol": "UDP",
            "state": "OPEN",
            "service": None,
        },
        69: {
            "ip": "192.168.246.136",
            "port": 69,
            "protocol": "UDP",
            "state": "OPEN|FILTERED",
            "service": None,
        },
        123: {
            "ip": "192.168.246.136",
            "port": 123,
            "protocol": "UDP",
            "state": "CLOSED",
            "service": None,
        },
    }

    with patch.object(
        scanner,
        "_scan_port",
        side_effect=lambda target, port: fake_results[port],
    ):
        results = scanner.scan(
            "192.168.246.136",
            [123, 53, 69],
        )

    ports = [result["port"] for result in results]

    assert ports == [53, 69, 123]


def test_scanner_rejects_invalid_timeout():
    with pytest.raises(ValueError):
        UDPScanner(timeout=0)


def test_scanner_rejects_invalid_worker_count():
    with pytest.raises(ValueError):
        UDPScanner(max_workers=0)
