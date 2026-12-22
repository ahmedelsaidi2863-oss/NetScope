
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from app.core.scope import validate_network
from app.discovery.arp_discovery import ARPDiscovery


def main():

    if len(sys.argv) not in (2, 3):
        print(
            "Usage: arp_helper.py NETWORK [INTERFACE]",
            file=sys.stderr
        )
        return 2

    try:
        network = validate_network(sys.argv[1])

        interface = sys.argv[2] if len(sys.argv) == 3 else None

        results = ARPDiscovery().scan(
            str(network),
            interface=interface,
            timeout=2.0
        )

        print(json.dumps(results))
        return 0

    except Exception as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
