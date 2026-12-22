"""
NetScope Service Fingerprint Database.

Maps well-known TCP and UDP ports to expected services.
This database provides baseline identification; actual service detection
uses protocol probes, banner grabbing, and TLS inspection.
"""

SERVICE_FINGERPRINTS = {
    7: {"service": "ECHO", "protocol": "TCP/UDP"},
    20: {"service": "FTP-DATA", "protocol": "TCP"},
    21: {"service": "FTP", "protocol": "TCP"},
    22: {"service": "SSH", "protocol": "TCP"},
    23: {"service": "TELNET", "protocol": "TCP"},
    25: {"service": "SMTP", "protocol": "TCP"},
    37: {"service": "TIME", "protocol": "TCP/UDP"},
    49: {"service": "TACACS", "protocol": "TCP/UDP"},
    53: {"service": "DNS", "protocol": "TCP/UDP"},
    67: {"service": "DHCP-SERVER", "protocol": "UDP"},
    68: {"service": "DHCP-CLIENT", "protocol": "UDP"},
    69: {"service": "TFTP", "protocol": "UDP"},
    79: {"service": "FINGER", "protocol": "TCP"},
    80: {"service": "HTTP", "protocol": "TCP"},
    88: {"service": "KERBEROS", "protocol": "TCP/UDP"},
    110: {"service": "POP3", "protocol": "TCP"},
    111: {"service": "RPCBIND", "protocol": "TCP/UDP"},
    113: {"service": "IDENT", "protocol": "TCP"},
    119: {"service": "NNTP", "protocol": "TCP"},
    123: {"service": "NTP", "protocol": "UDP"},
    135: {"service": "MSRPC", "protocol": "TCP/UDP"},
    137: {"service": "NETBIOS-NS", "protocol": "TCP/UDP"},
    138: {"service": "NETBIOS-DGM", "protocol": "UDP"},
    139: {"service": "NETBIOS-SSN", "protocol": "TCP"},
    143: {"service": "IMAP", "protocol": "TCP"},
    161: {"service": "SNMP", "protocol": "UDP"},
    162: {"service": "SNMPTRAP", "protocol": "UDP"},
    179: {"service": "BGP", "protocol": "TCP"},
    389: {"service": "LDAP", "protocol": "TCP/UDP"},
    443: {"service": "HTTPS", "protocol": "TCP"},
    445: {"service": "SMB", "protocol": "TCP/UDP"},
    465: {"service": "SMTPS", "protocol": "TCP"},
    500: {"service": "ISAKMP", "protocol": "UDP"},
    512: {"service": "REXEC", "protocol": "TCP"},
    513: {"service": "RLOGIN", "protocol": "TCP"},
    514: {"service": "RSH", "protocol": "TCP"},
    515: {"service": "LPD", "protocol": "TCP"},
    520: {"service": "RIP", "protocol": "UDP"},
    548: {"service": "AFP", "protocol": "TCP"},
    554: {"service": "RTSP", "protocol": "TCP/UDP"},
    587: {"service": "SUBMISSION", "protocol": "TCP"},
    631: {"service": "IPP", "protocol": "TCP/UDP"},
    636: {"service": "LDAPS", "protocol": "TCP"},
    873: {"service": "RSYNC", "protocol": "TCP"},
    993: {"service": "IMAPS", "protocol": "TCP"},
    995: {"service": "POP3S", "protocol": "TCP"},
    1080: {"service": "SOCKS", "protocol": "TCP"},
    1099: {"service": "RMI-REGISTRY", "protocol": "TCP"},
    1433: {"service": "MSSQL", "protocol": "TCP"},
    1434: {"service": "MSSQL-UDP", "protocol": "UDP"},
    1521: {"service": "ORACLE-TNS", "protocol": "TCP"},
    1524: {"service": "INGRESLOCK-BINDSHELL", "protocol": "TCP"},
    1723: {"service": "PPTP", "protocol": "TCP"},
    1883: {"service": "MQTT", "protocol": "TCP"},
    1900: {"service": "UPNP-SSDP", "protocol": "UDP"},
    2049: {"service": "NFS", "protocol": "TCP/UDP"},
    2121: {"service": "FTP-ALT", "protocol": "TCP"},
    2375: {"service": "DOCKER-API", "protocol": "TCP"},
    2376: {"service": "DOCKER-TLS", "protocol": "TCP"},
    3000: {"service": "HTTP-DEV", "protocol": "TCP"},
    3306: {"service": "MySQL", "protocol": "TCP"},
    3389: {"service": "RDP", "protocol": "TCP/UDP"},
    3632: {"service": "DISTCCD", "protocol": "TCP"},
    4500: {"service": "IPSEC-NAT-T", "protocol": "UDP"},
    5000: {"service": "HTTP-APP", "protocol": "TCP"},
    5060: {"service": "SIP", "protocol": "TCP/UDP"},
    5353: {"service": "MDNS", "protocol": "UDP"},
    5432: {"service": "PostgreSQL", "protocol": "TCP"},
    5672: {"service": "AMQP", "protocol": "TCP"},
    5900: {"service": "VNC", "protocol": "TCP"},
    5901: {"service": "VNC-1", "protocol": "TCP"},
    5985: {"service": "WINRM-HTTP", "protocol": "TCP"},
    5986: {"service": "WINRM-HTTPS", "protocol": "TCP"},
    6000: {"service": "X11", "protocol": "TCP"},
    6379: {"service": "REDIS", "protocol": "TCP"},
    6667: {"service": "IRC", "protocol": "TCP"},
    6697: {"service": "IRCS", "protocol": "TCP"},
    8000: {"service": "HTTP-ALT", "protocol": "TCP"},
    8009: {"service": "AJP13", "protocol": "TCP"},
    8080: {"service": "HTTP-ALT", "protocol": "TCP"},
    8180: {"service": "TOMCAT-HTTP", "protocol": "TCP"},
    8443: {"service": "HTTPS-ALT", "protocol": "TCP"},
    8787: {"service": "DRB-RUBY", "protocol": "TCP"},
    8888: {"service": "HTTP-ALT2", "protocol": "TCP"},
    9000: {"service": "HTTP-ADMIN", "protocol": "TCP"},
    9090: {"service": "HTTP-CONSOLE", "protocol": "TCP"},
    9200: {"service": "ELASTICSEARCH", "protocol": "TCP"},
    11211: {"service": "MEMCACHED", "protocol": "TCP/UDP"},
    27017: {"service": "MONGODB", "protocol": "TCP"},
}


def identify_service(port: int, protocol: str = "TCP") -> str:
    """Identify the expected service based on port and protocol."""
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError("Port must be an integer.")

    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")

    protocol = protocol.upper()
    if protocol not in {"TCP", "UDP"}:
        raise ValueError("Protocol must be TCP or UDP.")

    fingerprint = SERVICE_FINGERPRINTS.get(port)
    if fingerprint is None:
        return "UNKNOWN"

    supported_protocols = fingerprint["protocol"].split("/")
    if protocol not in supported_protocols:
        return "UNKNOWN"

    return fingerprint["service"]
