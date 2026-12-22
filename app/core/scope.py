import ipaddress

from app.config.settings import (
    AUTHORIZED_NETWORKS,
    MAX_TARGETS,
    MAX_WORKERS_LIMIT,
)


class ScopeValidationError(Exception):
    """Raised when a requested target is outside authorized scope."""


def validate_network(network_input: str) -> ipaddress.IPv4Network:
    """Validate an IPv4 network/CIDR against authorized RFC1918 ranges and size caps."""
    if not isinstance(network_input, str) or not network_input.strip():
        raise ScopeValidationError("Target network must be a non-empty string.")

    try:
        network = ipaddress.ip_network(
            network_input.strip(),
            strict=False,
        )
    except ValueError as error:
        raise ScopeValidationError(f"Invalid network: {error}") from error

    if network.version != 4:
        raise ScopeValidationError("Only IPv4 networks are supported.")

    authorized = [ipaddress.ip_network(item) for item in AUTHORIZED_NETWORKS]

    if not any(network.subnet_of(allowed) for allowed in authorized):
        raise ScopeValidationError(
            "Target is outside authorized private ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)."
        )

    if network.num_addresses > MAX_TARGETS:
        raise ScopeValidationError(
            f"Network exceeds the limit of {MAX_TARGETS} addresses."
        )

    return network


def validate_target(target: str) -> str:
    """Validate a single IPv4 host address against authorized scope."""
    if not isinstance(target, str) or not target.strip():
        raise ValueError("Invalid or unauthorized target: empty IP address.")

    try:
        address = ipaddress.ip_address(target.strip())
    except ValueError as error:
        raise ValueError(f"Invalid or unauthorized target: {error}") from error

    if address.version != 4:
        raise ValueError("Invalid or unauthorized target: Only IPv4 targets are supported.")

    validate_network(f"{address}/32")
    return str(address)


def validate_scanner_params(timeout: float, max_workers: int) -> None:
    """Validate shared timeout and concurrency limits for scanners."""
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 10:
        raise ValueError("Timeout must be between 0 and 10 seconds.")

    if isinstance(max_workers, bool) or not isinstance(max_workers, int) or not 1 <= max_workers <= MAX_WORKERS_LIMIT:
        raise ValueError(f"Workers must be between 1 and {MAX_WORKERS_LIMIT}.")


def get_target_summary(network_input: str) -> dict:
    """Return a structured IP addressing plan summary for a validated network."""
    network = validate_network(network_input)
    usable = list(network.hosts())
    first_usable = str(usable[0]) if usable else str(network.network_address)
    last_usable = str(usable[-1]) if usable else str(network.broadcast_address)

    return {
        "network": str(network),
        "netmask": str(network.netmask),
        "prefixlen": network.prefixlen,
        "total_addresses": network.num_addresses,
        "usable_hosts": len(usable) if network.prefixlen < 31 else network.num_addresses,
        "first_address": str(network.network_address),
        "last_address": str(network.broadcast_address),
        "first_usable": first_usable,
        "last_usable": last_usable,
        "authorized": True,
    }
