from app.intelligence import NmapValidator, OSFingerprinter
from app.risk_engine import AttackSurfaceAssessor


SAMPLE_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up" reason="arp-response"/>
    <address addr="192.168.246.136" addrtype="ipv4"/>
    <address addr="00:0C:29:FA:DD:2A" addrtype="mac"/>
    <ports>
      <port protocol="tcp" portid="21">
        <state state="open"/>
        <service name="ftp" product="vsftpd" version="2.3.4"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="4.7p1"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="Apache httpd" version="2.2.8"/>
      </port>
    </ports>
    <os>
      <osmatch name="Linux 2.6.9 - 2.6.33" accuracy="100"/>
    </os>
  </host>
  <runstats>
    <finished elapsed="4.52"/>
  </runstats>
</nmaprun>
"""


def test_os_fingerprinter_linux_metasploitable():
    fp = OSFingerprinter()
    host = {"ip": "192.168.246.136", "ttl": 64, "vendor": "VMware, Inc."}
    ports = [
        {"port": 21, "protocol": "TCP", "state": "OPEN", "banner": "220 (vsFTPd 2.3.4)", "version": "vsFTPd 2.3.4"},
        {"port": 22, "protocol": "TCP", "state": "OPEN", "banner": "SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1", "version": "OpenSSH_4.7p1"},
        {"port": 80, "protocol": "TCP", "state": "OPEN", "banner": "Server: Apache/2.2.8 (Ubuntu)", "version": "Apache/2.2.8"},
        {"port": 1524, "protocol": "TCP", "state": "OPEN", "banner": "root@metasploitable:/#", "version": None},
    ]
    profile = fp.fingerprint(host, ports)
    assert profile["os_family"] == "Linux/Unix"
    assert profile["confidence"] >= 70
    assert "Intentionally Vulnerable" in profile["device_role"]


def test_os_fingerprinter_windows():
    fp = OSFingerprinter()
    host = {"ip": "192.168.246.50", "ttl": 128, "vendor": "Microsoft Hyper-V"}
    ports = [
        {"port": 135, "protocol": "TCP", "state": "OPEN", "banner": "", "version": ""},
        {"port": 3389, "protocol": "TCP", "state": "OPEN", "banner": "", "version": ""},
        {"port": 80, "protocol": "TCP", "state": "OPEN", "banner": "Server: Microsoft-IIS/10.0", "version": "Microsoft-IIS/10.0"},
    ]
    profile = fp.fingerprint(host, ports)
    assert profile["os_family"] == "Windows"
    assert profile["confidence"] >= 75


def test_attack_surface_assessor_detects_critical_findings():
    assessor = AttackSurfaceAssessor()
    host = {"ip": "192.168.246.136", "hostname": "metasploitable.local"}
    ports = [
        {"port": 21, "protocol": "TCP", "state": "OPEN", "service": "FTP", "banner": "220 (vsFTPd 2.3.4)", "version": "vsFTPd 2.3.4"},
        {"port": 23, "protocol": "TCP", "state": "OPEN", "service": "TELNET", "banner": "", "version": None},
        {"port": 1524, "protocol": "TCP", "state": "OPEN", "service": "INGRESLOCK-BINDSHELL", "banner": "", "version": None},
    ]
    enums = [
        {"port": 21, "protocol": "TCP", "service": "FTP", "summary": "Anonymous login ALLOWED", "indicators": ["ftp_anonymous_login"], "details": {}},
    ]
    assessment = assessor.assess_host(host, ports, enums)
    assert assessment["risk_rating"] == "CRITICAL"
    assert assessment["attack_surface_score"] >= 60
    titles = [f["title"] for f in assessment["findings"]]
    assert any("1524" in t for t in titles)
    assert any("vsFTPd 2.3.4" in t for t in titles)
    assert any("Anonymous FTP" in t for t in titles)


def test_nmap_xml_parser_and_comparison():
    parsed = NmapValidator.parse_nmap_xml(SAMPLE_NMAP_XML)
    assert parsed["elapsed_seconds"] == 4.52
    assert len(parsed["hosts"]) == 1
    nm_host = parsed["hosts"][0]
    assert nm_host["ip"] == "192.168.246.136"
    assert [p["port"] for p in nm_host["ports"]] == [21, 22, 80]

    ns_host = {
        "ip": "192.168.246.136",
        "ports": [
            {"port": 21, "protocol": "TCP", "state": "OPEN", "service": "FTP", "version": "vsFTPd 2.3.4"},
            {"port": 22, "protocol": "TCP", "state": "OPEN", "service": "SSH", "version": "OpenSSH_4.7p1"},
            {"port": 80, "protocol": "TCP", "state": "OPEN", "service": "HTTP", "version": "Apache/2.2.8"},
        ],
    }
    comp = NmapValidator.compare_host(ns_host, nm_host, netscope_duration=2.1, nmap_duration=4.52)
    assert comp["tcp_recall_pct"] == 100.0
    assert comp["tcp_precision_pct"] == 100.0
    assert comp["tcp_jaccard_pct"] == 100.0
    assert comp["version_detection_pct"] == 100.0
