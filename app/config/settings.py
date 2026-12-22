from pathlib import Path

# Project root directory
BASE_DIR = Path(__file__).resolve().parents[2]

# Application information
APP_NAME = "NetScope"
APP_VERSION = "2.0.0"
APP_DESCRIPTION = (
    "Custom Python Network Reconnaissance and "
    "Attack Surface Assessment Tool"
)

# Project directories
RESULTS_DIR = BASE_DIR / "results"
LOGS_DIR = RESULTS_DIR / "logs"
REPORTS_DIR = RESULTS_DIR / "reports"
SCANS_DIR = RESULTS_DIR / "scans"
DB_PATH = RESULTS_DIR / "netscope.db"

# Network scanning safety limits
MAX_TARGETS = 256
DEFAULT_TIMEOUT = 2.0
DEFAULT_MAX_WORKERS = 20
MAX_WORKERS_LIMIT = 50
MAX_PORTS_PER_SCAN = 1024

# Authorized private IPv4 ranges (RFC 1918)
AUTHORIZED_NETWORKS = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
]

# Curated port presets for reconnaissance workflows
PORT_PRESETS = {
    "quick": [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143,
        443, 445, 512, 513, 514, 1099, 1433, 1524, 2049,
        3306, 3389, 5432, 5900, 8080,
    ],
    "standard": [
        20, 21, 22, 23, 25, 53, 69, 79, 80, 88, 110, 111,
        113, 119, 135, 137, 139, 143, 161, 389, 443, 445,
        465, 512, 513, 514, 515, 587, 631, 636, 873, 993,
        995, 1099, 1433, 1521, 1524, 2049, 2121, 2375, 3306,
        3389, 3632, 5000, 5432, 5900, 5985, 6000, 6379,
        6667, 6697, 8000, 8009, 8080, 8180, 8443, 8787,
        9000, 9200, 27017,
    ],
    "well-known": list(range(1, 1025)),
    "udp-common": [
        53, 67, 68, 69, 111, 123, 137, 138, 161, 162,
        445, 500, 514, 520, 631, 1434, 1900, 2049, 4500, 5353,
    ],
}

# Create required runtime directories
for directory in [
    RESULTS_DIR,
    LOGS_DIR,
    REPORTS_DIR,
    SCANS_DIR,
]:
    directory.mkdir(parents=True, exist_ok=True)
