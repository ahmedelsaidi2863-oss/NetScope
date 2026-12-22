
from unittest.mock import patch

import pytest
from app.core.scope import ScopeValidationError
from app.scanning import TCPScanner


def test_reject_public_target():
    scanner = TCPScanner()

    with pytest.raises(ScopeValidationError):
        scanner.scan("8.8.8.8", [80])

def test_reject_invalid_port():
    scanner = TCPScanner()

    with pytest.raises(ValueError):
        scanner.scan("192.168.246.136", [70000])


def test_reject_empty_ports():
    scanner = TCPScanner()

    with pytest.raises(ValueError):
        scanner.scan("192.168.246.136", [])


def test_scan_returns_sorted_results():
    scanner = TCPScanner(max_workers=2)

    fake_results = {
        80: {
            "ip": "192.168.246.136",
            "port": 80,
            "protocol": "TCP",
            "state": "OPEN",
            "service": None,
        },
        22: {
            "ip": "192.168.246.136",
            "port": 22,
            "protocol": "TCP",
            "state": "OPEN",
            "service": None,
        },
        21: {
            "ip": "192.168.246.136",
            "port": 21,
            "protocol": "TCP",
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
            [80, 22, 21],
        )

    ports = [result["port"] for result in results]

    assert ports == [21, 22, 80]


def test_scanner_rejects_invalid_timeout():
    with pytest.raises(ValueError):
        TCPScanner(timeout=0)


def test_scanner_rejects_invalid_worker_count():
    with pytest.raises(ValueError):
        TCPScanner(max_workers=0)
