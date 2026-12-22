import ipaddress
import logging
import socket

logger = logging.getLogger("NetScope.discovery.hostname")


def resolve_hostname(ip: str) -> str | None:
    """Resolve PTR / reverse hostname for an IPv4 address if available."""
    try:
        address = str(ipaddress.ip_address(ip))
        hostname = socket.gethostbyaddr(address)[0]
        return hostname
    except (socket.herror, socket.gaierror, OSError, ValueError):
        logger.debug("Hostname unavailable for %s", ip)
        return None
