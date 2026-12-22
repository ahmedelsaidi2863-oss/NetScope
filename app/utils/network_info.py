"""Local reconnaissance environment and network configuration inspection."""

import ipaddress
import os
import platform
import re
import shutil
import socket
import subprocess


def is_privileged() -> bool:
    """Return True if the current process runs with elevated privileges."""
    if platform.system().lower() == "windows":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False

    return hasattr(os, "geteuid") and os.geteuid() == 0


def _detect_primary_ip() -> str | None:
    """Determine the primary outbound local IPv4 address without transmitting packets."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("10.255.255.254", 1))
            return sock.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return None


def _get_linux_interfaces_and_gateway() -> tuple[list[dict], str | None]:
    interfaces: list[dict] = []
    gateway: str | None = None

    ip_bin = shutil.which("ip")
    if ip_bin:
        try:
            res = subprocess.run(
                [ip_bin, "-o", "-4", "addr", "show"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    match = re.search(r"^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+/\d+)", line)
                    if match:
                        iface, cidr = match.group(1), match.group(2)
                        if iface == "lo":
                            continue
                        net = ipaddress.ip_network(cidr, strict=False)
                        interfaces.append({
                            "interface": iface,
                            "ip": cidr.split("/")[0],
                            "cidr": cidr,
                            "network": str(net),
                        })
        except (OSError, subprocess.TimeoutExpired, ValueError):
            pass

    try:
        with open("/proc/net/route", "r", encoding="utf-8") as route_file:
            next(route_file, None)
            for line in route_file:
                fields = line.strip().split()
                if len(fields) >= 3 and fields[1] == "00000000":
                    gw_hex = fields[2]
                    gw_bytes = bytes.fromhex(gw_hex)
                    gateway = ".".join(str(b) for b in reversed(gw_bytes))
                    break
    except OSError:
        pass

    return interfaces, gateway


def _get_windows_interfaces_and_gateway() -> tuple[list[dict], str | None]:
    interfaces: list[dict] = []
    gateway: str | None = None
    primary = _detect_primary_ip()
    if primary:
        interfaces.append({
            "interface": "primary",
            "ip": primary,
            "cidr": f"{primary}/24",
            "network": str(ipaddress.ip_network(f"{primary}/24", strict=False)),
        })
    return interfaces, gateway


def _get_dns_servers() -> list[str]:
    try:
        import dns.resolver
        resolver = dns.resolver.Resolver()
        return [str(ns) for ns in resolver.nameservers]
    except Exception:
        return []


def collect_environment_info() -> dict:
    """Collect local reconnaissance host metadata and dependency readiness."""
    system = platform.system()
    if system.lower() == "linux":
        interfaces, gateway = _get_linux_interfaces_and_gateway()
    else:
        interfaces, gateway = _get_windows_interfaces_and_gateway()

    def _can_import(mod: str) -> bool:
        try:
            __import__(mod)
            return True
        except Exception:
            return False

    return {
        "hostname": socket.gethostname(),
        "os": f"{system} {platform.release()}",
        "platform": platform.platform(),
        "python_version": platform.python_version(),
        "is_privileged": is_privileged(),
        "primary_ip": _detect_primary_ip(),
        "interfaces": interfaces,
        "default_gateway": gateway,
        "dns_servers": _get_dns_servers(),
        "capabilities": {
            "scapy": _can_import("scapy.all"),
            "dnspython": _can_import("dns.resolver"),
            "pyside6": _can_import("PySide6"),
            "reportlab": _can_import("reportlab"),
            "python_docx": _can_import("docx"),
            "nmap_validation_binary": shutil.which("nmap") is not None,
        },
    }
