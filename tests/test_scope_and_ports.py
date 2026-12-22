import pytest

from app.core.scope import ScopeValidationError, get_target_summary, validate_network
from app.scanning.port_validator import parse_port_range
from app.utils.oui_lookup import lookup_vendor


def test_parse_port_range_presets_and_lists():
    assert 22 in parse_port_range("quick")
    assert 3306 in parse_port_range("standard")
    assert len(parse_port_range("well-known")) == 1024
    assert parse_port_range("22,80,443,8000-8002") == [22, 80, 443, 8000, 8001, 8002]


def test_parse_port_range_rejects_oversized():
    with pytest.raises(ValueError):
        parse_port_range("1-2000")


def test_scope_summary_details():
    summary = get_target_summary("192.168.246.0/24")
    assert summary["netmask"] == "255.255.255.0"
    assert summary["total_addresses"] == 256
    assert summary["usable_hosts"] == 254
    assert summary["authorized"] is True


def test_scope_rejects_public_network():
    with pytest.raises(ScopeValidationError):
        validate_network("1.1.1.0/24")


def test_oui_lookup():
    assert lookup_vendor("00:0c:29:fa:dd:2a") == "VMware, Inc."
    assert lookup_vendor("08-00-27-11-22-33") == "Oracle VirtualBox"
    assert lookup_vendor(None) is None
