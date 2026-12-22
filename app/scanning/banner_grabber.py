import logging
import re
import socket
import ssl
import struct
from concurrent.futures import ThreadPoolExecutor, as_completed

from app.config.settings import (
    DEFAULT_TIMEOUT,
    DEFAULT_MAX_WORKERS,
    MAX_PORTS_PER_SCAN,
)
from app.core.scope import validate_scanner_params, validate_target
from app.scanning.port_validator import validate_ports
from app.scanning.service_fingerprints import identify_service

logger = logging.getLogger("NetScope.scanning.banner")

HTTP_PORTS = {80, 8000, 8008, 8080, 8180, 8888, 9000, 9090, 3000, 5000}
HTTPS_PORTS = {443, 8443}
TLS_WRAP_PORTS = {443, 465, 636, 993, 995, 8443}


def build_smbv1_negotiate() -> bytes:
    """Build a valid NetBIOS-framed SMBv1 Negotiate Protocol Request packet."""
    dialects = (
        b"\x02PC NETWORK PROGRAM 1.0\x00"
        b"\x02LANMAN1.0\x00"
        b"\x02Windows for Workgroups 3.1a\x00"
        b"\x02LM1.2X002\x00"
        b"\x02LANMAN2.1\x00"
        b"\x02NT LM 0.12\x00"
    )
    smb_header = (
        b"\xffSMB\x72\x00\x00\x00\x00\x18\x53\xc8"
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        b"\x00\x00\xff\xfe\x00\x00\x00\x00"
    )
    smb_body = smb_header + b"\x00" + struct.pack("<H", len(dialects)) + dialects
    return struct.pack(">I", len(smb_body)) + smb_body


# Safe SMBv1 Negotiate Protocol Request (no authentication / no exploit payload)
_SMBV1_NEGOTIATE = build_smbv1_negotiate()

# PostgreSQL SSLRequest message
_PGSQL_SSL_REQUEST = b"\x00\x00\x00\x08\x04\xd2\x16\x2f"


class BannerGrabber:
    """
    Custom TCP Banner Grabbing and Service Identification Engine.

    Connects to authorized TCP targets, negotiates safe protocol greetings
    (HTTP/HTTPS, TLS certs, FTP, SSH, Telnet IAC, SMTP, MySQL, PostgreSQL,
    SMB, VNC, IRC, Redis), and extracts product/version metadata.
    Does not exploit services or submit authentication credentials.
    """

    def __init__(
        self,
        timeout: float = DEFAULT_TIMEOUT,
        max_workers: int = DEFAULT_MAX_WORKERS,
    ):
        validate_scanner_params(timeout, max_workers)
        self.timeout = float(timeout)
        self.max_workers = max_workers

    def _validate_target(self, target: str) -> str:
        return validate_target(target)

    def _extract_version(self, banner: str) -> str | None:
        """Extract a likely product/version string from a service banner."""
        patterns = [
            r"OpenSSH[_ /-][^\s]+",
            r"Dropbear[_ /-][^\s]+",
            r"vsftpd\s+[0-9][0-9A-Za-z._-]*",
            r"ProFTPD\s+[0-9][0-9A-Za-z._-]*",
            r"Pure-FTPd[^\s]*",
            r"Apache[/ ]+[0-9][^\s]*",
            r"Apache-Coyote[/ ]+[0-9][^\s]*",
            r"nginx[/ ]+[0-9][^\s]*",
            r"Microsoft-IIS[/ ]+[0-9][^\s]*",
            r"lighttpd[/ ]+[0-9][^\s]*",
            r"Postfix(?:\s*\([^\)]+\))?",
            r"Sendmail\s+[0-9][^\s;]*",
            r"Exim\s+[0-9][^\s]*",
            r"Dovecot[^\r\n]*",
            r"Unreal[0-9]+\.[0-9A-Za-z._-]*",
            r"RFB\s+[0-9]+\.[0-9]+",
            r"Samba\s+[0-9][0-9A-Za-z._-]*",
            r"PHP[/ ]+[0-9][0-9A-Za-z._-]*",
            r"Jetty\([^\)]+\)",
            r"Werkzeug[/ ]+[0-9][^\s]*",
            r"Redis\s+[0-9][^\s]*",
        ]

        for pattern in patterns:
            match = re.search(pattern, banner, re.IGNORECASE)
            if match:
                extracted = match.group(0).strip().rstrip(",;")
                if extracted.endswith(")") and "(" not in extracted:
                    extracted = extracted.rstrip(")")
                return extracted

        return None

    def _extract_mysql_version(self, data: bytes) -> str | None:
        """Extract the server version from a MySQL initial handshake packet."""
        if len(data) < 6:
            return None

        # MySQL protocol version 10
        if data[4] != 10:
            return None

        version_data = data[5:].split(b"\x00", 1)[0]
        try:
            version = version_data.decode("ascii")
        except UnicodeDecodeError:
            return None

        return version or None

    @staticmethod
    def _clean_text(data: bytes, limit: int = 1000) -> str:
        text = data.decode("utf-8", errors="replace")
        cleaned = "".join(
            ch for ch in text if ch.isprintable() or ch in "\r\n\t"
        ).strip()
        return cleaned[:limit]

    @staticmethod
    def _strip_telnet_iac(sock: socket.socket, initial: bytes) -> bytes:
        """Respond WONT/DONT to Telnet IAC option requests and collect follow-up banner."""
        buf = bytearray()
        chunks = [initial]

        for _ in range(3):
            data = chunks.pop(0) if chunks else b""
            if not data:
                try:
                    data = sock.recv(2048)
                except socket.timeout:
                    break
            if not data:
                break

            reply = bytearray()
            i = 0
            while i < len(data):
                if data[i] == 0xFF and i + 2 < len(data):
                    cmd, opt = data[i + 1], data[i + 2]
                    if cmd in (251, 252):  # WILL/WONT -> DONT
                        reply.extend([255, 254, opt])
                    elif cmd in (253, 254):  # DO/DONT -> WONT
                        reply.extend([255, 252, opt])
                    i += 3
                else:
                    buf.append(data[i])
                    i += 1

            if reply:
                try:
                    sock.sendall(bytes(reply))
                except OSError:
                    break
            if buf and not reply:
                break

        return bytes(buf)

    @staticmethod
    def _extract_tls_metadata(secure_sock: ssl.SSLSocket) -> dict:
        cert = {}
        try:
            cert = secure_sock.getpeercert() or {}
        except Exception:
            cert = {}

        def _flatten(name_tuples):
            items = []
            for rdn in name_tuples or ():
                for key, val in rdn:
                    items.append(f"{key}={val}")
            return ", ".join(items) if items else None

        cipher_info = secure_sock.cipher()
        return {
            "tls_version": secure_sock.version(),
            "cipher": cipher_info[0] if cipher_info else None,
            "subject": _flatten(cert.get("subject")),
            "issuer": _flatten(cert.get("issuer")),
            "not_after": cert.get("notAfter"),
        }

    def _probe_tls_service(self, sock: socket.socket, target: str, port: int) -> tuple[bytes, dict]:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        with context.wrap_socket(sock, server_hostname=target) as secure_sock:
            tls_info = self._extract_tls_metadata(secure_sock)
            if port in HTTPS_PORTS:
                secure_sock.sendall(
                    b"HEAD / HTTP/1.1\r\n"
                    b"Host: " + target.encode() +
                    b"\r\nUser-Agent: NetScope/2.0\r\nConnection: close\r\n\r\n"
                )
            try:
                data = secure_sock.recv(4096)
            except socket.timeout:
                data = b""
            return data, tls_info

    def _probe_plain_service(self, sock: socket.socket, target: str, port: int) -> bytes:
        if port in HTTP_PORTS:
            sock.sendall(
                b"HEAD / HTTP/1.1\r\n"
                b"Host: " + target.encode() +
                b"\r\nUser-Agent: NetScope/2.0\r\nConnection: close\r\n\r\n"
            )
            try:
                return sock.recv(4096)
            except socket.timeout:
                return b""

        if port == 5432:
            sock.sendall(_PGSQL_SSL_REQUEST)
            try:
                return sock.recv(64)
            except socket.timeout:
                return b""

        if port == 445:
            sock.sendall(_SMBV1_NEGOTIATE)
            try:
                return sock.recv(4096)
            except socket.timeout:
                return b""

        if port == 6379:
            sock.sendall(b"PING\r\n")
            try:
                return sock.recv(1024)
            except socket.timeout:
                return b""

        # Passive banner read first for server-speaks-first protocols (SSH, FTP, SMTP, VNC, MySQL, Telnet)
        try:
            data = sock.recv(4096)
        except socket.timeout:
            data = b""

        if port == 23 and b"\xff" in data:
            return self._strip_telnet_iac(sock, data)

        if port == 21 and not data:
            sock.sendall(b"QUIT\r\n")
            try:
                data = sock.recv(4096)
            except socket.timeout:
                data = b""
        elif port in {25, 587} and data:
            try:
                sock.sendall(b"EHLO netscope.local\r\nQUIT\r\n")
                extra = sock.recv(2048)
                if extra:
                    data = data + b"\n" + extra
            except (socket.timeout, OSError):
                pass
        elif port in {6667, 6697} and not data:
            try:
                sock.sendall(b"NICK netscope\r\nUSER netscope 0 * :NetScope\r\nQUIT\r\n")
                data = sock.recv(4096)
            except (socket.timeout, OSError):
                pass
        elif port in {110, 143} and data:
            try:
                sock.sendall(b"QUIT\r\n" if port == 110 else b"A001 LOGOUT\r\n")
            except OSError:
                pass
        elif not data and port not in {22, 1524, 3306}:
            # Gentle newline probe for responsive line-based services
            try:
                sock.sendall(b"\r\n")
                data = sock.recv(2048)
            except (socket.timeout, OSError):
                data = b""

        return data

    def _grab_banner(self, target: str, port: int) -> dict:
        """Connect to a TCP service, collect its banner, and infer service/version."""
        result = {
            "ip": target,
            "port": port,
            "protocol": "TCP",
            "service": identify_service(port, "TCP"),
            "banner": None,
            "version": None,
            "tls_info": None,
            "state": "UNKNOWN",
        }

        try:
            with socket.create_connection((target, port), timeout=self.timeout) as sock:
                result["state"] = "OPEN"
                sock.settimeout(self.timeout)

                if port in TLS_WRAP_PORTS:
                    data, tls_info = self._probe_tls_service(sock, target, port)
                    result["tls_info"] = tls_info
                else:
                    data = self._probe_plain_service(sock, target, port)

                if data:
                    if port == 3306:
                        version = self._extract_mysql_version(data)
                        if version:
                            result["banner"] = f"MySQL handshake: {version}"
                            result["version"] = f"MySQL {version}"
                        elif len(data) > 4 and data[4] == 0xFF:
                            err_msg = self._clean_text(data[7:], 250)
                            result["banner"] = f"MySQL error response: {err_msg}"
                            result["version"] = "MySQL (access restricted)"
                        else:
                            result["banner"] = "MySQL binary handshake"
                    elif port == 5432 and data[:1] in (b"S", b"N"):
                        ssl_support = "SSL supported" if data[:1] == b"S" else "SSL not enabled"
                        result["banner"] = f"PostgreSQL SSLRequest reply ({ssl_support})"
                        result["version"] = "PostgreSQL"
                    elif port == 445 and b"SMB" in data:
                        cleaned_smb = self._clean_text(data, 500)
                        result["banner"] = cleaned_smb or "SMB Negotiate Protocol Response"
                        result["version"] = self._extract_version(cleaned_smb) or "SMB/Samba"
                    elif port == 6379 and (data.startswith(b"+PONG") or b"NOAUTH" in data):
                        cleaned_redis = self._clean_text(data, 200)
                        result["banner"] = cleaned_redis
                        result["version"] = "Redis"
                    elif port == 23 and b"\xff" in data:
                        result["banner"] = "Telnet negotiation data (binary)"
                    else:
                        banner = self._clean_text(data, 1000)
                        result["banner"] = banner or None
                        if banner:
                            result["version"] = self._extract_version(banner)
                            if result["version"] is None and port in HTTP_PORTS | HTTPS_PORTS:
                                server_match = re.search(r"^Server:\s*(.+)$", banner, re.IGNORECASE | re.MULTILINE)
                                if server_match:
                                    result["version"] = server_match.group(1).strip()

        except (socket.timeout, TimeoutError):
            result["state"] = "TIMEOUT"
        except ConnectionRefusedError:
            result["state"] = "CLOSED"
        except ssl.SSLError as error:
            result["state"] = "TLS_ERROR"
            logger.debug("TLS error on %s:%d: %s", target, port, error)
        except OSError as error:
            logger.debug("Banner grab error on %s:%d: %s", target, port, error)

        return result

    def scan(
        self,
        target: str,
        ports: list[int],
    ) -> list[dict]:
        """Collect banners and versions from an authorized IPv4 target's TCP ports."""
        target = self._validate_target(target)
        validated_ports = validate_ports(ports)

        if len(validated_ports) > MAX_PORTS_PER_SCAN:
            raise ValueError(f"Maximum {MAX_PORTS_PER_SCAN} ports per scan.")

        logger.info("Banner grabbing started: %s (%d ports)", target, len(validated_ports))

        results = []
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {
                executor.submit(self._grab_banner, target, port): port
                for port in validated_ports
            }
            for future in as_completed(futures):
                results.append(future.result())

        results.sort(key=lambda item: item["port"])

        logger.info("Banner grabbing completed: %s (%d ports)", target, len(results))
        return results
