import csv
import json
from datetime import datetime, timezone
from pathlib import Path

from app.config.settings import BASE_DIR


def export_results(network: str, results: list[dict]) -> str:
    output_dir = Path(BASE_DIR) / "results" / "scans"
    output_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    output_file = output_dir / f"discovery_{timestamp}.json"

    report = {
        "tool": "NetScope",
        "scan_type": "Network Discovery",
        "network": network,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "total_hosts": len(results),
        "hosts": results,
    }

    with output_file.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)

    return str(output_file)


def export_discovery_csv(results: list[dict], output_path: Path | None = None) -> str:
    output_dir = Path(BASE_DIR) / "results" / "scans"
    output_dir.mkdir(parents=True, exist_ok=True)

    if output_path is None:
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        output_path = output_dir / f"discovery_{timestamp}.csv"

    fieldnames = ["ip", "mac", "vendor", "hostname", "method", "status", "rtt_ms", "ttl"]
    with Path(output_path).open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
        writer.writeheader()
        for host in results:
            writer.writerow({key: host.get(key) for key in fieldnames})

    return str(output_path)
