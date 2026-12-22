import errno
import socket
import struct
import threading

from app.enumeration import ServiceEnumerator
from app.scanning import BannerGrabber, TCPScanner, UDPScanner


def _start_tcp_mock(handler):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]

    def _run():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                break
            try:
                handler(conn)
            finally:
                conn.close()

    threading.Thread(target=_run, daemon=True).start()
    return srv, port


def test_tcp_scanner_connect_real_socket(monkeypatch):
    srv, open_port = _start_tcp_mock(lambda c: None)

    # Find an unused closed port
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    closed_port = probe.getsockname()[1]
    probe.close()

    scanner = TCPScanner(timeout=3.0, max_workers=2, scan_mode="CONNECT")

    orig_socket = socket.socket

    class LoopbackSocket(orig_socket):
        def connect_ex(self, address):
            _, p = address
            return super().connect_ex(("127.0.0.1", p))

    monkeypatch.setattr(socket, "socket", LoopbackSocket)
    results = scanner.scan("192.168.246.136", [open_port, closed_port])
    srv.close()

    by_port = {r["port"]: r for r in results}
    assert by_port[open_port]["state"] == "OPEN"
    assert by_port[closed_port]["state"] == "CLOSED"


def test_udp_scanner_real_socket(monkeypatch):
    udp_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_srv.bind(("127.0.0.1", 0))
    udp_port = udp_srv.getsockname()[1]

    def _serve_udp():
        try:
            data, addr = udp_srv.recvfrom(1024)
            if data:
                udp_srv.sendto(b"NetScope-UDP-ACK", addr)
        except OSError:
            pass

    threading.Thread(target=_serve_udp, daemon=True).start()

    orig_socket = socket.socket

    class LoopbackUDPSocket(orig_socket):
        def connect(self, address):
            _, p = address
            return super().connect(("127.0.0.1", p))

    monkeypatch.setattr(socket, "socket", LoopbackUDPSocket)
    scanner = UDPScanner(timeout=1.0, max_workers=1)
    results = scanner.scan("192.168.246.136", [udp_port])
    udp_srv.close()

    assert results[0]["state"] == "OPEN"
    assert "NetScope-UDP-ACK" in (results[0]["banner"] or "")


def test_banner_grabber_real_socket_ssh(monkeypatch):
    def _ssh_handler(conn):
        conn.sendall(b"SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1\r\n")

    srv, local_port = _start_tcp_mock(_ssh_handler)
    real_create = socket.create_connection

    monkeypatch.setattr(
        socket,
        "create_connection",
        lambda addr, timeout=None: real_create(("127.0.0.1", local_port), timeout=timeout),
    )

    grabber = BannerGrabber(timeout=2.0, max_workers=1)
    res = grabber.scan("192.168.246.136", [22])
    srv.close()

    assert res[0]["state"] == "OPEN"
    assert res[0]["version"] == "OpenSSH_4.7p1"
    assert "Debian-8ubuntu1" in res[0]["banner"]


def test_service_enumerator_ftp_anonymous_and_vnc_and_redis(monkeypatch):
    # 1. FTP anonymous mock
    def _ftp_handler(conn):
        conn.sendall(b"220 (vsFTPd 2.3.4)\r\n")
        for _ in range(4):
            cmd = conn.recv(1024).decode("ascii", errors="ignore").strip()
            if not cmd:
                break
            if cmd.startswith("SYST"):
                conn.sendall(b"215 UNIX Type: L8\r\n")
            elif cmd.startswith("FEAT"):
                conn.sendall(b"211-Features:\r\n UTF8\r\n211 End\r\n")
            elif cmd.startswith("USER"):
                conn.sendall(b"331 Please specify the password.\r\n")
            elif cmd.startswith("PASS"):
                conn.sendall(b"230 Login successful.\r\n")
            elif cmd.startswith("QUIT"):
                conn.sendall(b"221 Goodbye.\r\n")
                break

    ftp_srv, ftp_port = _start_tcp_mock(_ftp_handler)
    real_create = socket.create_connection
    monkeypatch.setattr(
        socket,
        "create_connection",
        lambda addr, timeout=None: real_create(("127.0.0.1", ftp_port), timeout=timeout),
    )

    enum = ServiceEnumerator(timeout=2.0)
    ftp_res = enum.enumerate_service(
        "192.168.246.136",
        {"port": 21, "protocol": "TCP", "state": "OPEN", "service": "FTP"},
    )
    ftp_srv.close()
    assert ftp_res["details"]["anonymous_login"] is True
    assert "ftp_anonymous_login" in ftp_res["indicators"]

    # 2. VNC no-auth mock
    def _vnc_handler(conn):
        conn.sendall(b"RFB 003.008\n")
        conn.recv(64)
        conn.sendall(b"\x02\x01\x02")  # 2 security types: 1 (None), 2 (VNC Auth)

    vnc_srv, vnc_port = _start_tcp_mock(_vnc_handler)
    monkeypatch.setattr(
        socket,
        "create_connection",
        lambda addr, timeout=None: real_create(("127.0.0.1", vnc_port), timeout=timeout),
    )
    vnc_res = enum.enumerate_service(
        "192.168.246.136",
        {"port": 5900, "protocol": "TCP", "state": "OPEN", "service": "VNC"},
    )
    vnc_srv.close()
    assert vnc_res["details"]["no_auth_offered"] is True
    assert "vnc_no_authentication" in vnc_res["indicators"]

    # 3. RPCbind XDR dump mock
    def _rpc_handler(conn):
        conn.recv(1024)
        header = struct.pack(">IIIIIII", 0x80000030, 0x12345678, 1, 0, 0, 0, 0)
        entry1 = struct.pack(">IIIII", 1, 100003, 3, 6, 2049)  # NFS TCP/2049
        end_mark = struct.pack(">I", 0)
        conn.sendall(header + entry1 + end_mark)

    rpc_srv, rpc_port = _start_tcp_mock(_rpc_handler)
    monkeypatch.setattr(
        socket,
        "create_connection",
        lambda addr, timeout=None: real_create(("127.0.0.1", rpc_port), timeout=timeout),
    )
    rpc_res = enum.enumerate_service(
        "192.168.246.136",
        {"port": 111, "protocol": "TCP", "state": "OPEN", "service": "RPCBIND"},
    )
    rpc_srv.close()
    assert len(rpc_res["details"]["rpc_programs"]) == 1
    assert rpc_res["details"]["rpc_programs"][0]["port"] == 2049
    assert "rpc_services_enumerated" in rpc_res["indicators"]
