import socket
import struct
import threading

import pytest

from app.core.scope import ScopeValidationError
from app.enumeration import ServiceEnumerator


def test_parse_ssh_kexinit():
    def _nl(items):
        raw = ",".join(items).encode("ascii")
        return struct.pack(">I", len(raw)) + raw

    payload = (
        b"\x14"
        + b"\x00" * 16
        + _nl(["diffie-hellman-group1-sha1", "curve25519-sha256"])
        + _nl(["ssh-rsa", "ssh-dss"])
        + _nl(["aes128-cbc", "aes128-gcm@openssh.com"])
        + _nl(["aes128-cbc"])
        + _nl(["hmac-sha1"])
        + _nl(["hmac-sha1"])
    )
    parsed = ServiceEnumerator._parse_ssh_kexinit(payload)
    assert "diffie-hellman-group1-sha1" in parsed["kex_algorithms"]
    assert "ssh-dss" in parsed["server_host_key_algorithms"]
    assert "aes128-cbc" in parsed["encryption_c2s"]


def test_enumerate_host_skips_non_open_ports():
    enum = ServiceEnumerator(timeout=1.0, max_workers=2)
    results = enum.enumerate_host(
        "192.168.246.136",
        [
            {"port": 80, "protocol": "TCP", "state": "CLOSED", "service": "HTTP"},
            {"port": 53, "protocol": "UDP", "state": "OPEN|FILTERED", "service": "DNS"},
        ],
    )
    assert results == []


def test_enumerate_host_rejects_public_ip():
    enum = ServiceEnumerator()
    with pytest.raises(ScopeValidationError):
        enum.enumerate_host("8.8.8.8", [])


def test_enumerate_udp_snmp_indicator():
    enum = ServiceEnumerator()
    finding = enum.enumerate_service(
        "192.168.246.136",
        {
            "port": 161,
            "protocol": "UDP",
            "state": "OPEN",
            "service": "SNMP",
            "banner": "Linux metasploitable 2.6.24",
        },
    )
    assert "snmp_default_community" in finding["indicators"]


def test_enumerate_legacy_ports_indicators():
    enum = ServiceEnumerator()
    bindshell = enum.enumerate_service(
        "192.168.246.136",
        {"port": 1524, "protocol": "TCP", "state": "OPEN", "service": "INGRESLOCK-BINDSHELL"},
    )
    assert "potential_bindshell_backdoor" in bindshell["indicators"]

    rsh = enum.enumerate_service(
        "192.168.246.136",
        {"port": 514, "protocol": "TCP", "state": "OPEN", "service": "RSH"},
    )
    assert "cleartext_legacy_rservice" in rsh["indicators"]


def test_http_header_parser():
    raw = (
        "HTTP/1.1 200 OK\r\n"
        "Server: Apache/2.2.8 (Ubuntu)\r\n"
        "X-Powered-By: PHP/5.2.4\r\n"
        "\r\n"
        "<html><head><title>Metasploitable2 - Linux</title></head></html>"
    )
    status, headers, body = ServiceEnumerator._parse_http_headers(raw)
    assert "200 OK" in status
    assert headers["server"] == "Apache/2.2.8 (Ubuntu)"
    assert headers["x-powered-by"] == "PHP/5.2.4"
    assert "Metasploitable2" in body


def test_enumerate_http_against_local_mock(monkeypatch):
    # Spin up a local ephemeral HTTP server and route the validated private IP connect to it
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.bind(("127.0.0.1", 0))
    server_sock.listen(5)
    local_port = server_sock.getsockname()[1]

    def _serve():
        for _ in range(3):
            try:
                conn, _ = server_sock.accept()
            except OSError:
                break
            req = conn.recv(1024).decode("ascii", errors="ignore")
            if req.startswith("OPTIONS"):
                conn.sendall(b"HTTP/1.1 200 OK\r\nAllow: GET, HEAD, OPTIONS, TRACE\r\nConnection: close\r\n\r\n")
            elif "/robots.txt" in req:
                conn.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nDisallow: /admin/\n")
            else:
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nServer: Apache/2.2.8\r\nX-Powered-By: PHP/5.2.4\r\n"
                    b"Connection: close\r\n\r\n<title>Lab Web</title>"
                )
            conn.close()

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()

    real_create_conn = socket.create_connection

    def _fake_create_conn(addr, timeout=None, *args, **kwargs):
        return real_create_conn(("127.0.0.1", local_port), timeout=timeout)

    monkeypatch.setattr(socket, "create_connection", _fake_create_conn)

    enum = ServiceEnumerator(timeout=2.0)
    res = enum.enumerate_service(
        "192.168.246.136",
        {"port": 80, "protocol": "TCP", "state": "OPEN", "service": "HTTP"},
    )
    server_sock.close()

    assert res["details"]["server"] == "Apache/2.2.8"
    assert res["details"]["title"] == "Lab Web"
    assert "TRACE" in res["details"]["allowed_methods"]
    assert "risky_http_methods" in res["indicators"]
    assert "missing_security_headers" in res["indicators"]
    assert "Disallow: /admin/" in res["details"]["robots_txt"]
