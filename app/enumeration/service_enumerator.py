import logging
import re
import socket
import ssl
import struct
from concurrent.futures import ThreadPoolExecutor, as_completed

from app.config.settings import DEFAULT_TIMEOUT, DEFAULT_MAX_WORKERS
from app.core.scope import validate_scanner_params, validate_target
from app.scanning.banner_grabber import build_smbv1_negotiate

logger = logging.getLogger("NetScope.enumeration")

HTTP_PORTS = {80, 3000, 5000, 8000, 8008, 8080, 8180, 8888, 9000, 9090}
HTTPS_PORTS = {443, 8443}


class ServiceEnumerator:
    """
    Non-destructive protocol enumeration engine for exposed TCP/UDP services.

    Extracts service configuration, advertised capabilities, HTTP headers,
    TLS certificate details, SSH cryptographic algorithms, RPC program mappings,
    SMB dialect exposure, VNC authentication modes, and FTP anonymous checks
    using pure Python sockets without performing exploitation.
    """

    def __init__(
        self,
        timeout: float = DEFAULT_TIMEOUT,
        max_workers: int = DEFAULT_MAX_WORKERS,
    ):
        validate_scanner_params(timeout, max_workers)
        self.timeout = float(timeout)
        self.max_workers = max_workers

    def enumerate_service(self, target: str, port_entry: dict) -> dict:
        """Enumerate one discovered open port record."""
        target = validate_target(target)
        port = int(port_entry["port"])
        protocol = port_entry.get("protocol", "TCP").upper()
        service = port_entry.get("service", "UNKNOWN")

        finding = {
            "ip": target,
            "port": port,
            "protocol": protocol,
            "service": service,
            "summary": "",
            "details": {},
            "indicators": [],
        }

        if protocol == "UDP":
            return self._enumerate_udp(port_entry, finding)

        try:
            if port in HTTP_PORTS or port in HTTPS_PORTS:
                return self._enumerate_http(target, port, finding, use_tls=(port in HTTPS_PORTS))
            if port in {21, 2121}:
                return self._enumerate_ftp(target, port, finding)
            if port == 22:
                return self._enumerate_ssh(target, port, finding)
            if port in {25, 465, 587}:
                return self._enumerate_smtp(target, port, finding, use_tls=(port == 465))
            if port == 111:
                return self._enumerate_rpcbind(target, port, finding)
            if port == 445:
                return self._enumerate_smb(target, port, finding)
            if port in {5900, 5901}:
                return self._enumerate_vnc(target, port, finding)
            if port == 6379:
                return self._enumerate_redis(target, port, finding)
            if port == 1099:
                return self._enumerate_jrmi(target, port, finding)
            if port in {512, 513, 514}:
                finding["summary"] = f"Legacy Berkeley r-service ({service}) exposed on port {port}."
                finding["indicators"].append("cleartext_legacy_rservice")
                return finding
            if port == 1524:
                finding["summary"] = "Port 1524 (ingreslock/bindshell) open - critical backdoor indicator."
                finding["indicators"].append("potential_bindshell_backdoor")
                return finding
            if port == 23:
                finding["summary"] = "Cleartext Telnet service exposed."
                finding["indicators"].append("cleartext_protocol")
                return finding
            if port == 3306:
                banner = port_entry.get("banner") or ""
                finding["summary"] = banner or "MySQL database listener exposed."
                finding["details"] = {"version": port_entry.get("version")}
                finding["indicators"].append("database_exposed")
                return finding
            if port == 5432:
                banner = port_entry.get("banner") or ""
                finding["summary"] = banner or "PostgreSQL database listener exposed."
                finding["indicators"].append("database_exposed")
                return finding

            banner = port_entry.get("banner")
            finding["summary"] = f"Banner collected: {banner[:120]}" if banner else f"Open TCP service {service} on port {port}."
            if port_entry.get("version"):
                finding["details"]["version"] = port_entry["version"]
            return finding

        except Exception as error:
            logger.debug("Enumeration error on %s:%d: %s", target, port, error)
            finding["summary"] = f"Enumeration incomplete: {error}"
            return finding

    def enumerate_host(self, target: str, port_entries: list[dict]) -> list[dict]:
        """Concurrently enumerate all OPEN ports for a validated target IP."""
        target = validate_target(target)
        targets_to_enum = [entry for entry in port_entries if entry.get("state") == "OPEN"]
        if not targets_to_enum:
            return []

        results: list[dict] = []
        with ThreadPoolExecutor(max_workers=min(self.max_workers, len(targets_to_enum))) as executor:
            futures = {
                executor.submit(self.enumerate_service, target, entry): entry["port"]
                for entry in targets_to_enum
            }
            for future in as_completed(futures):
                results.append(future.result())

        results.sort(key=lambda item: (item["protocol"], item["port"]))
        return results

    @staticmethod
    def _enumerate_udp(port_entry: dict, finding: dict) -> dict:
        banner = port_entry.get("banner")
        port = finding["port"]
        if port == 161:
            finding["summary"] = f"SNMP UDP/161 responded to 'public' community probe: {banner}"
            finding["indicators"].append("snmp_default_community")
        elif port == 53:
            finding["summary"] = f"DNS service responded on UDP/53: {banner or 'response received'}"
        elif port == 137:
            finding["summary"] = f"NetBIOS Name Service responded on UDP/137: {banner or 'active'}"
            finding["indicators"].append("netbios_info_disclosure")
        elif port == 111:
            finding["summary"] = "RPCbind responder active on UDP/111."
        else:
            finding["summary"] = f"UDP port {port} responded ({banner or 'active service'})."
        if banner:
            finding["details"]["response"] = banner
        return finding

    def _http_exchange(self, target: str, port: int, request_bytes: bytes, use_tls: bool) -> tuple[str, dict | None]:
        tls_meta = None
        with socket.create_connection((target, port), timeout=self.timeout) as sock:
            sock.settimeout(self.timeout)
            if use_tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with ctx.wrap_socket(sock, server_hostname=target) as ssock:
                    cert = ssock.getpeercert() or {}
                    cipher = ssock.cipher()
                    tls_meta = {
                        "tls_version": ssock.version(),
                        "cipher": cipher[0] if cipher else None,
                        "subject": str(cert.get("subject")) if cert.get("subject") else None,
                    }
                    ssock.sendall(request_bytes)
                    raw = self._recv_all(ssock, max_bytes=16384)
            else:
                sock.sendall(request_bytes)
                raw = self._recv_all(sock, max_bytes=16384)

        return raw.decode("utf-8", errors="replace"), tls_meta

    @staticmethod
    def _recv_all(sock: socket.socket, max_bytes: int = 16384) -> bytes:
        chunks = []
        total = 0
        while total < max_bytes:
            try:
                chunk = sock.recv(min(4096, max_bytes - total))
            except socket.timeout:
                break
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks)

    @staticmethod
    def _parse_http_headers(raw_response: str) -> tuple[str, dict[str, str], str]:
        if "\r\n\r\n" in raw_response:
            head, body = raw_response.split("\r\n\r\n", 1)
        elif "\n\n" in raw_response:
            head, body = raw_response.split("\n\n", 1)
        else:
            head, body = raw_response, ""

        lines = head.splitlines()
        status_line = lines[0].strip() if lines else ""
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                key, value = line.split(":", 1)
                headers[key.strip().lower()] = value.strip()
        return status_line, headers, body

    def _enumerate_http(self, target: str, port: int, finding: dict, use_tls: bool) -> dict:
        get_req = (
            f"GET / HTTP/1.1\r\nHost: {target}:{port}\r\n"
            f"User-Agent: NetScope/2.0\r\nConnection: close\r\n\r\n"
        ).encode()
        raw_get, tls_meta = self._http_exchange(target, port, get_req, use_tls)
        status_line, headers, body = self._parse_http_headers(raw_get)

        title_match = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
        title = re.sub(r"\s+", " ", title_match.group(1)).strip() if title_match else None

        # Check allowed HTTP methods via OPTIONS
        methods_allowed = []
        try:
            opt_req = (
                f"OPTIONS / HTTP/1.1\r\nHost: {target}:{port}\r\n"
                f"User-Agent: NetScope/2.0\r\nConnection: close\r\n\r\n"
            ).encode()
            raw_opt, _ = self._http_exchange(target, port, opt_req, use_tls)
            _, opt_headers, _ = self._parse_http_headers(raw_opt)
            allow_val = opt_headers.get("allow") or opt_headers.get("public") or ""
            methods_allowed = [m.strip().upper() for m in allow_val.split(",") if m.strip()]
        except OSError:
            pass

        # Check robots.txt
        robots_entries = []
        try:
            rob_req = (
                f"GET /robots.txt HTTP/1.1\r\nHost: {target}:{port}\r\n"
                f"User-Agent: NetScope/2.0\r\nConnection: close\r\n\r\n"
            ).encode()
            raw_rob, _ = self._http_exchange(target, port, rob_req, use_tls)
            rob_status, _, rob_body = self._parse_http_headers(raw_rob)
            if "200" in rob_status and rob_body:
                for line in rob_body.splitlines():
                    stripped = line.strip()
                    if stripped and not stripped.startswith("#") and ":" in stripped:
                        robots_entries.append(stripped)
                        if len(robots_entries) >= 10:
                            break
        except OSError:
            pass

        # Security headers inspection
        expected_sec_headers = [
            "x-frame-options",
            "x-content-type-options",
            "content-security-policy",
        ]
        if use_tls:
            expected_sec_headers.append("strict-transport-security")

        missing_headers = [hdr for hdr in expected_sec_headers if hdr not in headers]

        server = headers.get("server")
        powered_by = headers.get("x-powered-by")

        if not use_tls:
            finding["indicators"].append("cleartext_http")
        if server:
            finding["indicators"].append("server_header_disclosed")
        if powered_by:
            finding["indicators"].append("powered_by_disclosed")
        if any(m in {"PUT", "DELETE", "TRACE"} for m in methods_allowed):
            finding["indicators"].append("risky_http_methods")
        if missing_headers:
            finding["indicators"].append("missing_security_headers")
        if robots_entries:
            finding["indicators"].append("robots_txt_present")

        finding["details"] = {
            "status_line": status_line,
            "server": server,
            "x_powered_by": powered_by,
            "title": title,
            "allowed_methods": methods_allowed,
            "missing_security_headers": missing_headers,
            "robots_txt": robots_entries,
            "tls": tls_meta,
        }

        summary_parts = [status_line or ("HTTPS" if use_tls else "HTTP")]
        if server:
            summary_parts.append(f"Server: {server}")
        if title:
            summary_parts.append(f"Title: {title[:50]}")
        if methods_allowed:
            summary_parts.append(f"Methods: {','.join(methods_allowed)}")
        finding["summary"] = " | ".join(summary_parts)
        return finding

    def _enumerate_ftp(self, target: str, port: int, finding: dict) -> dict:
        with socket.create_connection((target, port), timeout=self.timeout) as sock:
            sock.settimeout(self.timeout)
            banner = self._recv_line(sock)

            sock.sendall(b"SYST\r\n")
            syst_resp = self._recv_line(sock)

            sock.sendall(b"FEAT\r\n")
            feat_resp = self._recv_multiline(sock)

            anonymous_allowed = False
            sock.sendall(b"USER anonymous\r\n")
            user_resp = self._recv_line(sock)
            if user_resp.startswith("331"):
                sock.sendall(b"PASS guest@netscope.local\r\n")
                pass_resp = self._recv_line(sock)
                anonymous_allowed = pass_resp.startswith("230")
            elif user_resp.startswith("230"):
                anonymous_allowed = True

            try:
                sock.sendall(b"QUIT\r\n")
            except OSError:
                pass

        finding["indicators"].append("cleartext_protocol")
        if anonymous_allowed:
            finding["indicators"].append("ftp_anonymous_login")

        finding["details"] = {
            "banner": banner,
            "syst": syst_resp,
            "features": [line.strip() for line in feat_resp.splitlines()[1:-1]] if feat_resp else [],
            "anonymous_login": anonymous_allowed,
        }
        anon_str = "Anonymous login ALLOWED" if anonymous_allowed else "Anonymous login denied"
        finding["summary"] = f"FTP {syst_resp or ''} | {anon_str}".strip()
        return finding

    @staticmethod
    def _recv_line(sock: socket.socket) -> str:
        try:
            data = sock.recv(2048)
            return data.decode("utf-8", errors="replace").strip()
        except (socket.timeout, OSError):
            return ""

    @staticmethod
    def _recv_multiline(sock: socket.socket) -> str:
        try:
            data = sock.recv(4096)
            return data.decode("utf-8", errors="replace").strip()
        except (socket.timeout, OSError):
            return ""

    @staticmethod
    def _parse_ssh_kexinit(payload: bytes) -> dict:
        """Parse an SSH_MSG_KEXINIT (type 20) payload according to RFC 4253."""
        if not payload or payload[0] != 20 or len(payload) < 17:
            return {}

        offset = 17  # 1 byte msg code + 16 bytes cookie
        field_names = [
            "kex_algorithms",
            "server_host_key_algorithms",
            "encryption_c2s",
            "encryption_s2c",
            "mac_c2s",
            "mac_s2c",
        ]
        parsed: dict[str, list[str]] = {}
        for name in field_names:
            if offset + 4 > len(payload):
                break
            length = struct.unpack(">I", payload[offset:offset + 4])[0]
            offset += 4
            if offset + length > len(payload):
                break
            raw_list = payload[offset:offset + length].decode("ascii", errors="replace")
            offset += length
            parsed[name] = [item for item in raw_list.split(",") if item]
        return parsed

    def _enumerate_ssh(self, target: str, port: int, finding: dict) -> dict:
        with socket.create_connection((target, port), timeout=self.timeout) as sock:
            sock.settimeout(self.timeout)
            banner = self._recv_line(sock)
            sock.sendall(b"SSH-2.0-NetScope_2.0\r\n")

            kex_data = {}
            try:
                raw_pkt = sock.recv(4096)
                # Find SSH binary packet header (4-byte len, 1-byte pad_len, 1-byte msg_code=20)
                if len(raw_pkt) >= 6:
                    pkt_len = struct.unpack(">I", raw_pkt[:4])[0]
                    pad_len = raw_pkt[4]
                    if pkt_len <= len(raw_pkt) - 4 and pkt_len > pad_len + 1:
                        payload = raw_pkt[5:4 + pkt_len - pad_len]
                        kex_data = self._parse_ssh_kexinit(payload)
            except (socket.timeout, OSError, struct.error):
                pass

        weak_algos = []
        for alg in kex_data.get("kex_algorithms", []):
            if "sha1" in alg or "group1-" in alg:
                weak_algos.append(alg)
        for alg in kex_data.get("encryption_c2s", []):
            if alg.endswith("-cbc") or "arcfour" in alg or "3des" in alg:
                weak_algos.append(alg)
        for alg in kex_data.get("server_host_key_algorithms", []):
            if alg == "ssh-dss":
                weak_algos.append(alg)

        if weak_algos:
            finding["indicators"].append("ssh_weak_algorithms")

        finding["details"] = {
            "banner": banner,
            "kex": kex_data,
            "weak_algorithms": sorted(set(weak_algos)),
        }
        weak_note = f" | Weak algos: {len(set(weak_algos))}" if weak_algos else ""
        finding["summary"] = f"{banner}{weak_note}"
        return finding

    def _enumerate_smtp(self, target: str, port: int, finding: dict, use_tls: bool) -> dict:
        with socket.create_connection((target, port), timeout=self.timeout) as sock:
            sock.settimeout(self.timeout)
            if use_tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                conn = ctx.wrap_socket(sock, server_hostname=target)
            else:
                conn = sock

            greeting = self._recv_line(conn)
            conn.sendall(b"EHLO netscope.local\r\n")
            ehlo_resp = self._recv_multiline(conn)
            try:
                conn.sendall(b"QUIT\r\n")
            except OSError:
                pass
            if use_tls:
                conn.close()

        extensions = []
        for line in ehlo_resp.splitlines():
            cleaned = line.strip()
            if cleaned.startswith("250"):
                ext = cleaned[4:].strip()
                if ext:
                    extensions.append(ext)

        has_starttls = any("STARTTLS" in ext.upper() for ext in extensions)
        if not use_tls and not has_starttls:
            finding["indicators"].append("smtp_no_starttls")
        if any("VRFY" in ext.upper() for ext in extensions):
            finding["indicators"].append("smtp_vrfy_enabled")

        finding["details"] = {
            "greeting": greeting,
            "extensions": extensions,
            "starttls_supported": has_starttls or use_tls,
        }
        finding["summary"] = f"SMTP {greeting[:80]} | Extensions: {len(extensions)}"
        return finding

    def _enumerate_rpcbind(self, target: str, port: int, finding: dict) -> dict:
        """Send ONC-RPC v2 PMAPPROC_DUMP (proc 4) over TCP with record marking."""
        # Record mark: last fragment (0x80000000) | length 40
        rpc_call = struct.pack(
            ">IIIIIIIIIII",
            0x80000028,  # Fragment header (40 bytes)
            0x12345678,  # XID
            0,           # Msg type: CALL
            2,           # RPC version: 2
            100000,      # Program: Portmapper
            2,           # Version: 2
            4,           # Procedure: DUMP
            0, 0,        # AUTH_NULL cred
            0, 0,        # AUTH_NULL verf
        )

        programs: list[dict] = []
        with socket.create_connection((target, port), timeout=self.timeout) as sock:
            sock.settimeout(self.timeout)
            sock.sendall(rpc_call)
            raw = self._recv_all(sock, max_bytes=8192)

        if len(raw) >= 28:
            # Strip 4-byte TCP record marker + 24-byte RPC reply header
            body = raw[28:]
            offset = 0
            while offset + 4 <= len(body):
                value_follows = struct.unpack(">I", body[offset:offset + 4])[0]
                offset += 4
                if value_follows == 0 or offset + 16 > len(body):
                    break
                prog, vers, proto, rport = struct.unpack(">IIII", body[offset:offset + 16])
                offset += 16
                programs.append({
                    "program": prog,
                    "version": vers,
                    "protocol": "TCP" if proto == 6 else ("UDP" if proto == 17 else str(proto)),
                    "port": rport,
                })

        if programs:
            finding["indicators"].append("rpc_services_enumerated")
        finding["details"] = {"rpc_programs": programs}
        finding["summary"] = f"RPCbind dumped {len(programs)} registered RPC program mapping(s)."
        return finding

    def _enumerate_smb(self, target: str, port: int, finding: dict) -> dict:
        negotiate = build_smbv1_negotiate()
        smbv1_supported = False
        with socket.create_connection((target, port), timeout=self.timeout) as sock:
            sock.settimeout(self.timeout)
            sock.sendall(negotiate)
            resp = sock.recv(2048)
            smbv1_supported = b"\xffSMB" in resp

        if smbv1_supported:
            finding["indicators"].append("smbv1_enabled")
        finding["details"] = {"smbv1_supported": smbv1_supported}
        finding["summary"] = (
            "SMBv1 dialect accepted (legacy protocol exposure)."
            if smbv1_supported
            else "SMB service active (SMBv1 negotiate rejected)."
        )
        return finding

    def _enumerate_vnc(self, target: str, port: int, finding: dict) -> dict:
        with socket.create_connection((target, port), timeout=self.timeout) as sock:
            sock.settimeout(self.timeout)
            rfb_banner = sock.recv(64).decode("ascii", errors="replace").strip()
            sec_types: list[int] = []
            if rfb_banner.startswith("RFB "):
                sock.sendall(b"RFB 003.008\n")
                sec_data = sock.recv(64)
                if sec_data:
                    count = sec_data[0]
                    sec_types = list(sec_data[1:1 + count])

        no_auth = 1 in sec_types
        if no_auth:
            finding["indicators"].append("vnc_no_authentication")
        finding["details"] = {
            "rfb_version": rfb_banner,
            "security_types": sec_types,
            "no_auth_offered": no_auth,
        }
        finding["summary"] = f"VNC {rfb_banner} | Security types: {sec_types or 'unknown'}"
        return finding

    def _enumerate_redis(self, target: str, port: int, finding: dict) -> dict:
        with socket.create_connection((target, port), timeout=self.timeout) as sock:
            sock.settimeout(self.timeout)
            sock.sendall(b"INFO server\r\n")
            resp = sock.recv(4096).decode("utf-8", errors="replace")

        unauth = "redis_version:" in resp
        version = None
        if unauth:
            finding["indicators"].append("redis_unauthenticated")
            match = re.search(r"redis_version:([^\r\n]+)", resp)
            if match:
                version = match.group(1).strip()

        finding["details"] = {"unauthenticated_info": unauth, "redis_version": version}
        finding["summary"] = (
            f"Unauthenticated Redis server exposed (version {version or 'unknown'})."
            if unauth
            else "Redis server requires authentication."
        )
        return finding

    def _enumerate_jrmi(self, target: str, port: int, finding: dict) -> dict:
        with socket.create_connection((target, port), timeout=self.timeout) as sock:
            sock.settimeout(self.timeout)
            sock.sendall(b"JRMI\x00\x02K")
            resp = sock.recv(256)

        is_jrmi = resp.startswith(b"N")
        if is_jrmi:
            finding["indicators"].append("java_rmi_exposed")
        finding["details"] = {"jrmi_protocol_ack": is_jrmi}
        finding["summary"] = "Java RMI Registry (JRMI) service exposed." if is_jrmi else "TCP/1099 open."
        return finding
