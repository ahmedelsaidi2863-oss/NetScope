import logging
from scapy.all import ARP, Ether, srp

from app.utils.oui_lookup import lookup_vendor

logger = logging.getLogger("NetScope.discovery.arp")


class ARPDiscovery:
    """Discover live hosts on a directly connected IPv4 LAN using Scapy ARP frames."""

    def scan(
        self,
        network: str,
        interface: str | None = None,
        timeout: float = 2.0,
    ) -> list[dict]:
        if not 0 < timeout <= 10:
            raise ValueError("Timeout must be between 0 and 10 seconds.")

        packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=network)

        logger.info("Starting ARP discovery: %s", network)

        answered, _ = srp(
            packet,
            iface=interface,
            timeout=timeout,
            retry=1,
            verbose=False,
        )

        results = []
        seen = set()

        for _, response in answered:
            ip = response.psrc
            mac = response.hwsrc.lower()

            if ip in seen:
                continue

            seen.add(ip)
            results.append({
                "ip": ip,
                "mac": mac,
                "vendor": lookup_vendor(mac),
                "method": "ARP",
                "status": "UP",
                "rtt_ms": None,
                "ttl": None,
            })

        logger.info("ARP discovery completed: %d hosts", len(results))
        return results
