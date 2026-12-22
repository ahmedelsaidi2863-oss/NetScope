from app.config.settings import MAX_PORTS_PER_SCAN, PORT_PRESETS


def validate_ports(ports: list[int]) -> list[int]:
    """Validate and normalize a collection of TCP/UDP ports."""
    if not isinstance(ports, (list, tuple, set)):
        raise ValueError("Ports must be a list, tuple, or set.")

    if not ports:
        raise ValueError("At least one port is required.")

    validated = []
    for port in ports:
        if isinstance(port, bool) or not isinstance(port, int):
            raise ValueError("Port numbers must be integers.")

        if not 1 <= port <= 65535:
            raise ValueError(
                f"Invalid port number: {port}. "
                "Ports must be between 1 and 65535."
            )
        validated.append(port)

    return sorted(set(validated))


def _parse_single_range_or_port(token: str) -> list[int]:
    value = token.strip()
    if not value:
        raise ValueError("Empty port token.")

    if "-" in value:
        parts = value.split("-")
        if len(parts) != 2:
            raise ValueError("Invalid port range format.")

        try:
            start = int(parts[0].strip())
            end = int(parts[1].strip())
        except ValueError as error:
            raise ValueError("Port range must contain integers.") from error

        if not 1 <= start <= 65535:
            raise ValueError("Invalid starting port.")
        if not 1 <= end <= 65535:
            raise ValueError("Invalid ending port.")
        if start > end:
            raise ValueError("Start port cannot exceed end port.")
        if end - start + 1 > MAX_PORTS_PER_SCAN:
            raise ValueError(f"A maximum of {MAX_PORTS_PER_SCAN} ports is allowed per scan.")

        return list(range(start, end + 1))

    try:
        port = int(value)
    except ValueError as error:
        raise ValueError("Invalid port number.") from error

    return validate_ports([port])


def parse_port_range(port_range: str) -> list[int]:
    """
    Parse a port specification such as '80', '20-25', '22,80,443,8000-8010',
    or a named preset ('quick', 'standard', 'well-known', 'udp-common').
    """
    if not isinstance(port_range, str):
        raise ValueError("Port range must be a string.")

    value = port_range.strip()
    if not value:
        raise ValueError("Port specification cannot be empty.")

    preset_key = value.lower()
    if preset_key in PORT_PRESETS:
        return list(PORT_PRESETS[preset_key])

    if "," in value:
        collected: list[int] = []
        for token in value.split(","):
            collected.extend(_parse_single_range_or_port(token))
        normalized = validate_ports(collected)
        if len(normalized) > MAX_PORTS_PER_SCAN:
            raise ValueError(f"A maximum of {MAX_PORTS_PER_SCAN} ports is allowed per scan.")
        return normalized

    return _parse_single_range_or_port(value)
