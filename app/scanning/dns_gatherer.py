import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed

import dns.exception
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.reversename

from app.config.settings import DEFAULT_TIMEOUT


class DNSGatherer:
    """
    Custom DNS information gathering engine.

    Supports A, AAAA, MX, NS, TXT, CNAME, and PTR record lookups,
    plus SOA queries, batch reverse DNS sweeps, and direct nameserver probes.
    """

    SUPPORTED_RECORDS = [
        "A",
        "AAAA",
        "MX",
        "NS",
        "TXT",
        "CNAME",
    ]

    EXTENDED_RECORDS = SUPPORTED_RECORDS + ["SOA"]

    def __init__(self, timeout=DEFAULT_TIMEOUT):
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not 0 < timeout <= 10
        ):
            raise ValueError("Timeout must be between 0 and 10 seconds.")

        self.timeout = float(timeout)
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = self.timeout
        self.resolver.lifetime = self.timeout

    def _validate_domain(self, domain):
        if not isinstance(domain, str):
            raise ValueError("Domain must be a string.")

        domain = domain.strip().rstrip(".")
        if not domain or len(domain) > 253:
            raise ValueError("Invalid domain name.")

        try:
            domain = domain.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError("Invalid domain name.") from exc

        for label in domain.split("."):
            if (
                not label
                or len(label) > 63
                or label.startswith("-")
                or label.endswith("-")
                or not all(char.isalnum() or char == "-" for char in label)
            ):
                raise ValueError("Invalid domain name.")

        return domain.lower()

    def _resolve_type(self, domain: str, record_type: str) -> dict:
        result = {
            "domain": domain,
            "record_type": record_type,
            "records": [],
            "status": "SUCCESS",
            "error": None,
        }

        try:
            answers = self.resolver.resolve(
                domain,
                record_type,
                raise_on_no_answer=False,
            )

            if answers.rrset is not None:
                result["records"] = [answer.to_text() for answer in answers]
            elif answers.response.answer:
                result["records"] = [item.to_text() for item in answers.response.answer]
            else:
                result["status"] = "NO_RECORDS"

        except dns.resolver.NXDOMAIN:
            result["status"] = "NOT_FOUND"
            result["error"] = "Domain does not exist."
        except dns.resolver.NoNameservers:
            result["status"] = "ERROR"
            result["error"] = "No DNS nameservers available."
        except dns.exception.Timeout:
            result["status"] = "TIMEOUT"
            result["error"] = "DNS query timed out."
        except dns.exception.DNSException as exc:
            result["status"] = "ERROR"
            result["error"] = str(exc)

        return result

    def lookup(self, domain, record_type):
        domain = self._validate_domain(domain)

        if not isinstance(record_type, str):
            raise ValueError("Record type must be a string.")

        record_type = record_type.upper()
        if record_type not in self.SUPPORTED_RECORDS:
            raise ValueError("Unsupported DNS record type.")

        return self._resolve_type(domain, record_type)

    def reverse_lookup(self, ip_address):
        try:
            address = ipaddress.ip_address(ip_address)
        except ValueError as exc:
            raise ValueError("Invalid IP address.") from exc

        result = {
            "ip": str(address),
            "record_type": "PTR",
            "records": [],
            "status": "SUCCESS",
            "error": None,
        }

        try:
            reverse_name = dns.reversename.from_address(str(address))
            answers = self.resolver.resolve(reverse_name, "PTR")
            result["records"] = [answer.to_text() for answer in answers]
            if not result["records"]:
                result["status"] = "NO_RECORDS"
        except dns.resolver.NXDOMAIN:
            result["status"] = "NOT_FOUND"
            result["error"] = "No PTR record found."
        except dns.resolver.NoAnswer:
            result["status"] = "NO_RECORDS"
        except dns.resolver.NoNameservers:
            result["status"] = "ERROR"
            result["error"] = "No DNS nameservers available."
        except dns.exception.Timeout:
            result["status"] = "TIMEOUT"
            result["error"] = "DNS query timed out."
        except dns.exception.DNSException as exc:
            result["status"] = "ERROR"
            result["error"] = str(exc)

        return result

    def gather_all(self, domain):
        domain = self._validate_domain(domain)

        results = {
            "domain": domain,
            "records": {},
        }

        for record_type in self.SUPPORTED_RECORDS:
            results["records"][record_type] = self.lookup(domain, record_type)

        return results

    def gather_extended(self, domain: str) -> dict:
        """Query standard DNS records plus SOA metadata for comprehensive footprinting."""
        domain = self._validate_domain(domain)
        results = self.gather_all(domain)
        results["records"]["SOA"] = self._resolve_type(domain, "SOA")
        results["nameservers"] = [str(ns) for ns in self.resolver.nameservers]
        return results

    def reverse_sweep(self, ip_addresses: list[str], max_workers: int = 10) -> list[dict]:
        """Run concurrent PTR reverse DNS lookups across discovered host IPs."""
        if not ip_addresses:
            return []

        results: list[dict] = []
        with ThreadPoolExecutor(max_workers=min(max_workers, len(ip_addresses))) as executor:
            futures = {executor.submit(self.reverse_lookup, ip): ip for ip in ip_addresses}
            for future in as_completed(futures):
                results.append(future.result())

        results.sort(key=lambda item: ipaddress.ip_address(item["ip"]))
        return results

    def query_server(
        self,
        server_ip: str,
        qname: str = "version.bind",
        rdtype: str = "TXT",
        rdclass: str = "CH",
    ) -> dict:
        """Query a specific target DNS server directly (e.g., CHAOS version.bind)."""
        address = str(ipaddress.ip_address(server_ip))
        custom = dns.resolver.Resolver(configure=False)
        custom.nameservers = [address]
        custom.timeout = self.timeout
        custom.lifetime = self.timeout

        response_data = {
            "server": address,
            "qname": qname,
            "rdtype": rdtype,
            "rdclass": rdclass,
            "records": [],
            "status": "SUCCESS",
            "error": None,
        }
        try:
            answers = custom.resolve(
                qname,
                rdtype=rdtype,
                rdclass=dns.rdataclass.from_text(rdclass),
            )
            response_data["records"] = [ans.to_text() for ans in answers]
        except dns.exception.DNSException as exc:
            response_data["status"] = "NO_RESPONSE"
            response_data["error"] = str(exc)

        return response_data
