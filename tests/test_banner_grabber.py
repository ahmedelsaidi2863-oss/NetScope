import struct
import pytest

from app.scanning import BannerGrabber
from app.scanning.banner_grabber import build_smbv1_negotiate
from app.core.scope import ScopeValidationError


@pytest.fixture
def scanner():
    return BannerGrabber(timeout=3, max_workers=3)


def test_extract_ftp_version(scanner):
    banner = "220 (vsFTPd 2.3.4)"
    assert scanner._extract_version(banner) == "vsFTPd 2.3.4"


def test_extract_ssh_version(scanner):
    banner = "SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1"
    assert scanner._extract_version(banner) == "OpenSSH_4.7p1"


def test_extract_apache_version(scanner):
    banner = "Server: Apache/2.2.8 (Ubuntu)"
    assert scanner._extract_version(banner) == "Apache/2.2.8"


def test_extract_mysql_version(scanner):
    packet = (
        b"\x00\x00\x00"
        + b"\x00"  # Sequence ID
        + b"\x0a"  # MySQL protocol version
        + b"5.0.51a-3ubuntu5\x00"
        + b"\x00"
    )

    assert scanner._extract_mysql_version(packet) == (
        "5.0.51a-3ubuntu5"
    )

def test_invalid_target_rejected(scanner):
    with pytest.raises(ScopeValidationError):
        scanner.scan("8.8.8.8", [80])


def test_invalid_port_rejected(scanner):
    with pytest.raises(ValueError):
        scanner.scan("192.168.246.136", [70000])


def test_empty_ports_rejected(scanner):
    with pytest.raises(ValueError):
        scanner.scan("192.168.246.136", [])


def test_invalid_timeout_rejected():
    with pytest.raises(ValueError):
        BannerGrabber(timeout=20)


def test_invalid_workers_rejected():
    with pytest.raises(ValueError):
        BannerGrabber(max_workers=0)


def test_extract_postfix_keeps_closing_paren(scanner):
    banner = "220 metasploitable.localdomain ESMTP Postfix (Ubuntu)"
    assert scanner._extract_version(banner) == "Postfix (Ubuntu)"


def test_smbv1_negotiate_packet_lengths():
    pkt = build_smbv1_negotiate()
    nb_len = struct.unpack(">I", pkt[:4])[0]
    assert nb_len == len(pkt) - 4
    byte_count = struct.unpack("<H", pkt[4 + 33:4 + 35])[0]
    assert byte_count == len(pkt) - (4 + 35)

