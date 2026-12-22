"""Attack Surface Assessment, Vulnerability Indicator Matching, and Risk Prioritization Engine."""

from dataclasses import dataclass


SEVERITY_ORDER = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}


@dataclass(frozen=True)
class PortRiskRule:
    severity: str
    score: float
    title: str
    rationale: str
    recommendation: str


PORT_RISK_RULES: dict[int, PortRiskRule] = {
    1524: PortRiskRule(
        "CRITICAL",
        10.0,
        "Exposed Ingreslock / Bindshell Backdoor (TCP/1524)",
        "Port 1524 commonly hosts an unauthenticated root bindshell on vulnerable lab images.",
        "Immediately terminate the listener, inspect the host for compromise, and block TCP/1524.",
    ),
    23: PortRiskRule(
        "HIGH",
        8.2,
        "Cleartext Telnet Remote Administration (TCP/23)",
        "Telnet transmits credentials and commands in plaintext, enabling trivial sniffing and MITM attacks.",
        "Disable telnetd and enforce key-based SSHv2 administration.",
    ),
    512: PortRiskRule(
        "CRITICAL",
        9.1,
        "Legacy Berkeley rexec Service Exposed (TCP/512)",
        "Legacy r-services rely on weak host-based trust (.rhosts) and unencrypted sessions.",
        "Disable inetd/xinetd rexec services and migrate to SSH.",
    ),
    513: PortRiskRule(
        "CRITICAL",
        9.1,
        "Legacy Berkeley rlogin Service Exposed (TCP/513)",
        "rlogin allows passwordless trust via .rhosts and transmits all traffic unencrypted.",
        "Disable rlogind immediately and block port 513 at the host firewall.",
    ),
    514: PortRiskRule(
        "CRITICAL",
        9.1,
        "Legacy Berkeley rsh Service Exposed (TCP/514)",
        "rsh exposes remote command execution without encryption or strong authentication.",
        "Disable rshd immediately and restrict remote management to SSH.",
    ),
    3632: PortRiskRule(
        "CRITICAL",
        9.3,
        "Distributed C Compiler Daemon Exposed (TCP/3632)",
        "distccd frequently permits unauthenticated remote command execution if exposed to untrusted hosts.",
        "Restrict distccd to localhost or trusted build subnets via firewall rules, or disable the daemon.",
    ),
    2049: PortRiskRule(
        "HIGH",
        7.8,
        "Network File System (NFS) Exposed (Port 2049)",
        "Misconfigured NFS exports allow unauthorized mounting and read/write filesystem access.",
        "Restrict NFS exports to explicit host IPs, enable root_squash, and firewall port 2049.",
    ),
    111: PortRiskRule(
        "MEDIUM",
        5.8,
        "ONC-RPC / Portmapper Exposed (Port 111)",
        "Portmapper discloses internal RPC service registrations (NFS, mountd, status) to scanners.",
        "Restrict access to port 111 with host firewall rules if NFS/RPC is not required.",
    ),
    445: PortRiskRule(
        "HIGH",
        7.9,
        "SMB File Sharing Service Exposed (TCP/445)",
        "Exposed SMB increases exposure to relay attacks, brute-force, and legacy SMBv1 vulnerabilities.",
        "Disable SMBv1, require SMB signing/encryption, and restrict TCP/445 to internal trusted segments.",
    ),
    139: PortRiskRule(
        "MEDIUM",
        6.2,
        "NetBIOS Session Service Exposed (TCP/139)",
        "NetBIOS over TCP facilitates hostname/share enumeration and legacy SMB fallback.",
        "Disable NetBIOS over TCP/IP where modern SMB over TCP/445 or SFTP suffices.",
    ),
    21: PortRiskRule(
        "HIGH",
        7.4,
        "Unencrypted FTP Service Exposed (TCP/21)",
        "Standard FTP transmits credentials and file transfers in cleartext.",
        "Migrate to SFTP or FTPS and ensure anonymous FTP access is disabled.",
    ),
    2121: PortRiskRule(
        "MEDIUM",
        6.5,
        "Alternate Unencrypted FTP Service Exposed (TCP/2121)",
        "Alternate FTP listeners introduce unencrypted credential exposure and expanded surface.",
        "Decommission redundant FTP daemons or enforce encrypted SFTP.",
    ),
    25: PortRiskRule(
        "MEDIUM",
        5.3,
        "SMTP Mail Transfer Service Exposed (TCP/25)",
        "Internal SMTP daemons may allow user enumeration (VRFY/EXPN) or unencrypted relay if misconfigured.",
        "Restrict relay permissions, disable VRFY/EXPN, and enforce STARTTLS.",
    ),
    80: PortRiskRule(
        "MEDIUM",
        5.0,
        "Unencrypted HTTP Web Service Exposed (TCP/80)",
        "Plain HTTP leaks session cookies, headers, and application data on the wire.",
        "Redirect HTTP traffic to HTTPS with HSTS and enforce security headers.",
    ),
    8080: PortRiskRule(
        "MEDIUM",
        5.5,
        "Alternate HTTP Web/Proxy Port Exposed (TCP/8080)",
        "Alternate HTTP ports frequently host management consoles or unhardened application servers.",
        "Place internal web consoles behind TLS reverse proxies and restrict access.",
    ),
    8180: PortRiskRule(
        "HIGH",
        7.5,
        "Apache Tomcat / Management Interface Exposed (TCP/8180)",
        "Exposed Tomcat consoles can permit WAR deployment if default credentials are active.",
        "Restrict manager console access by IP, rotate default credentials, and patch Tomcat.",
    ),
    1099: PortRiskRule(
        "HIGH",
        8.0,
        "Java RMI Registry Exposed (TCP/1099)",
        "Exposed Java RMI registries are susceptible to deserialization and remote class-loading risks.",
        "Bind RMI to localhost or enforce firewall filtering and JEP 290 deserialization filters.",
    ),
    3306: PortRiskRule(
        "HIGH",
        7.5,
        "MySQL Database Listener Exposed on Network (TCP/3306)",
        "Direct network exposure of database ports increases brute-force and vulnerability attack surface.",
        "Bind MySQL to 127.0.0.1 if local-only, or enforce TLS and strict firewall allowlists.",
    ),
    5432: PortRiskRule(
        "HIGH",
        7.3,
        "PostgreSQL Database Listener Exposed on Network (TCP/5432)",
        "Database listeners should not be directly reachable from general user network segments.",
        "Restrict listen_addresses, enforce scram-sha-256 + SSL, and filter TCP/5432.",
    ),
    6379: PortRiskRule(
        "HIGH",
        8.5,
        "Redis In-Memory Store Exposed (TCP/6379)",
        "Redis exposed on network interfaces without ACL/AUTH allows arbitrary data read/write.",
        "Bind Redis to localhost, configure requirepass/ACL, and block port 6379 externally.",
    ),
    5900: PortRiskRule(
        "HIGH",
        7.6,
        "VNC Remote Desktop Service Exposed (TCP/5900)",
        "VNC often lacks transport encryption and relies on weak 8-character passwords.",
        "Tunnel VNC over SSH or VPN and restrict direct access to TCP/5900.",
    ),
    3389: PortRiskRule(
        "HIGH",
        7.2,
        "Remote Desktop Protocol (RDP) Exposed (TCP/3389)",
        "Direct RDP exposure is a prime target for credential spraying and remote desktop exploits.",
        "Require Network Level Authentication (NLA), MFA/VPN, and restrict RDP source IPs.",
    ),
    6667: PortRiskRule(
        "MEDIUM",
        6.0,
        "IRC Chat Service Exposed (TCP/6667)",
        "Unencrypted IRC services increase lateral noise and risk if running outdated daemons.",
        "Disable unnecessary IRC daemons or restrict to TLS (6697).",
    ),
    161: PortRiskRule(
        "HIGH",
        7.4,
        "SNMP Service Exposed (UDP/161)",
        "SNMPv1/v2c with default community strings exposes device inventory and routing tables.",
        "Migrate to SNMPv3 with authPriv and replace default 'public'/'private' community strings.",
    ),
    137: PortRiskRule(
        "MEDIUM",
        5.0,
        "NetBIOS Name Service Exposed (UDP/137)",
        "Discloses hostnames, workgroups, and MAC addresses to unauthenticated network probes.",
        "Disable NetBIOS over TCP/IP where not required.",
    ),
    8787: PortRiskRule(
        "HIGH",
        8.1,
        "Distributed Ruby (dRuby) Listener Exposed (TCP/8787)",
        "Exposed dRuby endpoints can allow untrusted method invocation.",
        "Bind dRuby to localhost and restrict network reachability.",
    ),
}

# Known vulnerable service/version signatures (detection-only, zero exploitation)
KNOWN_VULNERABLE_BANNERS = [
    (
        "vsftpd 2.3.4",
        "CRITICAL",
        9.8,
        "Known Vulnerable Software Signature: vsFTPd 2.3.4",
        "vsFTPd 2.3.4 (famous supply-chain backdoor distribution) was identified in the FTP banner.",
        "Immediately replace vsFTPd 2.3.4 with a verified, up-to-date FTP/SFTP daemon.",
    ),
    (
        "unreal3.2.8.1",
        "CRITICAL",
        9.8,
        "Known Vulnerable Software Signature: UnrealIRCd 3.2.8.1",
        "UnrealIRCd 3.2.8.1 contains a known backdoor distribution signature.",
        "Remove or upgrade UnrealIRCd immediately and audit host integrity.",
    ),
    (
        "openssh_4.",
        "HIGH",
        7.8,
        "End-of-Life SSH Daemon Detected (OpenSSH 4.x)",
        "OpenSSH 4.x relies on deprecated cryptographic primitives and has multiple historical CVEs.",
        "Upgrade OpenSSH to a supported 8.x/9.x release and disable SHA-1/CBC ciphers.",
    ),
    (
        "apache/2.2.",
        "HIGH",
        7.5,
        "End-of-Life Web Server Detected (Apache HTTP 2.2.x)",
        "Apache 2.2.x reached end-of-life and lacks modern security patches.",
        "Upgrade Apache HTTP Server to a maintained 2.4.x branch and suppress ServerTokens.",
    ),
    (
        "php/5.",
        "HIGH",
        7.5,
        "End-of-Life PHP Runtime Disclosed (PHP 5.x)",
        "X-Powered-By header discloses unsupported PHP 5.x runtime.",
        "Upgrade to a supported PHP 8.x runtime and disable expose_php.",
    ),
    (
        "5.0.51a",
        "HIGH",
        7.5,
        "Legacy MySQL 5.0.x Version Detected",
        "MySQL 5.0.51a is unsupported and vulnerable to multiple authentication and memory flaws.",
        "Upgrade MySQL/MariaDB to a supported release and bind to localhost if possible.",
    ),
]


class AttackSurfaceAssessor:
    """
    Computes prioritized risk findings, host attack surface scores, and
    actionable hardening recommendations from NetScope discovery, port, banner,
    and enumeration telemetry.
    """

    def assess_host(
        self,
        host_info: dict,
        ports: list[dict],
        enumerations: list[dict] | None = None,
        os_profile: dict | None = None,
    ) -> dict:
        ip = host_info.get("ip")
        findings: list[dict] = []
        seen_titles: set[str] = set()

        def _add_finding(
            severity: str,
            score: float,
            port: int | None,
            protocol: str,
            service: str,
            title: str,
            rationale: str,
            recommendation: str,
            evidence: str = "",
        ) -> None:
            dedup_key = f"{title}|{port}|{protocol}"
            if dedup_key in seen_titles:
                return
            seen_titles.add(dedup_key)
            findings.append({
                "ip": ip,
                "port": port,
                "protocol": protocol,
                "service": service,
                "severity": severity,
                "score": round(score, 1),
                "title": title,
                "rationale": rationale,
                "recommendation": recommendation,
                "evidence": evidence,
            })

        open_ports = [p for p in ports if p.get("state") == "OPEN"]

        # 1. Port-based exposure rules
        for p in open_ports:
            port_num = int(p["port"])
            proto = p.get("protocol", "TCP").upper()
            service = p.get("service", "UNKNOWN")
            banner = p.get("banner") or ""
            version = p.get("version") or ""
            combined = f"{banner} {version}".lower()

            rule = PORT_RISK_RULES.get(port_num)
            if rule:
                _add_finding(
                    rule.severity,
                    rule.score,
                    port_num,
                    proto,
                    service,
                    rule.title,
                    rule.rationale,
                    rule.recommendation,
                    evidence=banner[:160] if banner else f"{proto}/{port_num} OPEN",
                )
            else:
                _add_finding(
                    "INFO",
                    2.0,
                    port_num,
                    proto,
                    service,
                    f"Exposed Network Service ({service} on {proto}/{port_num})",
                    "Every open network port expands the host's reachable attack surface.",
                    f"Verify business justification for {proto}/{port_num} and restrict via firewall if unnecessary.",
                    evidence=banner[:160] if banner else f"{proto}/{port_num} OPEN",
                )

            # 2. Version/banner vulnerability signature rules
            for marker, sev, score, title, rationale, rec in KNOWN_VULNERABLE_BANNERS:
                if marker in combined:
                    _add_finding(
                        sev,
                        score,
                        port_num,
                        proto,
                        service,
                        title,
                        rationale,
                        rec,
                        evidence=f"Detected signature '{marker}' in banner/version",
                    )

        # 3. Enumeration indicator rules
        for enum in enumerations or []:
            port_num = enum.get("port")
            proto = enum.get("protocol", "TCP")
            service = enum.get("service", "UNKNOWN")
            indicators = set(enum.get("indicators") or [])
            details = enum.get("details") or {}

            if "ftp_anonymous_login" in indicators:
                _add_finding(
                    "HIGH",
                    8.0,
                    port_num,
                    proto,
                    service,
                    "Anonymous FTP Login Permitted",
                    "The FTP server accepted anonymous credentials without restriction.",
                    "Set anonymous_enable=NO in FTP configuration and migrate to SFTP.",
                    evidence=enum.get("summary", ""),
                )
            if "smbv1_enabled" in indicators:
                _add_finding(
                    "HIGH",
                    8.4,
                    port_num,
                    proto,
                    service,
                    "Legacy SMBv1 Protocol Dialect Enabled",
                    "SMBv1 lacks modern security controls and is associated with critical wormable flaws.",
                    "Disable SMBv1 protocol support and enforce SMBv2/v3 with signing.",
                    evidence=enum.get("summary", ""),
                )
            if "vnc_no_authentication" in indicators:
                _add_finding(
                    "CRITICAL",
                    9.4,
                    port_num,
                    proto,
                    service,
                    "Unauthenticated VNC Remote Desktop Access",
                    "VNC server advertises security type 1 (None), allowing GUI access without a password.",
                    "Enforce VNC authentication, restrict to localhost, and tunnel via SSH.",
                    evidence=f"RFB security types: {details.get('security_types')}",
                )
            if "redis_unauthenticated" in indicators:
                _add_finding(
                    "CRITICAL",
                    9.0,
                    port_num,
                    proto,
                    service,
                    "Unauthenticated Redis Instance Exposed",
                    "Redis responded to INFO server without authentication.",
                    "Configure bind 127.0.0.1 and strong authentication in redis.conf.",
                    evidence=enum.get("summary", ""),
                )
            if "ssh_weak_algorithms" in indicators:
                _add_finding(
                    "MEDIUM",
                    5.4,
                    port_num,
                    proto,
                    service,
                    "Weak Legacy SSH Cryptographic Algorithms Offered",
                    "SSH server advertises deprecated SHA-1, CBC, or DSA algorithms.",
                    "Harden /etc/ssh/sshd_config to allow only AEAD/SHA-2 algorithms.",
                    evidence=", ".join(details.get("weak_algorithms") or []),
                )
            if "risky_http_methods" in indicators:
                _add_finding(
                    "MEDIUM",
                    5.8,
                    port_num,
                    proto,
                    service,
                    "Potentially Dangerous HTTP Methods Enabled",
                    f"Web server allows methods: {details.get('allowed_methods')}.",
                    "Disable TRACE, PUT, and DELETE unless explicitly required by REST APIs.",
                    evidence=f"Allow: {details.get('allowed_methods')}",
                )
            if "missing_security_headers" in indicators:
                _add_finding(
                    "LOW",
                    3.2,
                    port_num,
                    proto,
                    service,
                    "Missing HTTP Security Hardening Headers",
                    f"Response omits protective headers: {details.get('missing_security_headers')}.",
                    "Configure X-Frame-Options, X-Content-Type-Options, CSP, and HSTS (on HTTPS).",
                    evidence=f"Missing: {details.get('missing_security_headers')}",
                )
            if "smtp_no_starttls" in indicators:
                _add_finding(
                    "LOW",
                    3.8,
                    port_num,
                    proto,
                    service,
                    "SMTP Does Not Advertise STARTTLS",
                    "Mail exchange occurs without opportunistic transport encryption.",
                    "Enable TLS certificates and STARTTLS on the SMTP MTA.",
                    evidence=enum.get("summary", ""),
                )
            if "snmp_default_community" in indicators:
                _add_finding(
                    "HIGH",
                    7.8,
                    port_num,
                    proto,
                    service,
                    "SNMP Responded to Default 'public' Community String",
                    "Default SNMP community string exposes system description and MIB data.",
                    "Upgrade to SNMPv3 and disable default community strings.",
                    evidence=enum.get("summary", ""),
                )

        findings.sort(
            key=lambda item: (SEVERITY_ORDER.get(item["severity"], 0), item["score"]),
            reverse=True,
        )

        # Compute normalized Attack Surface Score (0 - 100)
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        raw_weight = 0.0
        for item in findings:
            sev = item["severity"]
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
            raw_weight += item["score"]

        attack_surface_score = min(100, int(round((raw_weight / 45.0) * 100))) if findings else 0

        if severity_counts["CRITICAL"] > 0 or attack_surface_score >= 80:
            risk_rating = "CRITICAL"
        elif severity_counts["HIGH"] > 0 or attack_surface_score >= 55:
            risk_rating = "HIGH"
        elif severity_counts["MEDIUM"] > 0 or attack_surface_score >= 30:
            risk_rating = "MEDIUM"
        elif findings:
            risk_rating = "LOW"
        else:
            risk_rating = "MINIMAL"

        # Deduplicated top recommendations for this host
        recommendations = list(dict.fromkeys(f["recommendation"] for f in findings))

        return {
            "ip": ip,
            "hostname": host_info.get("hostname"),
            "os_guess": os_profile.get("os_guess") if os_profile else None,
            "open_port_count": len(open_ports),
            "attack_surface_score": attack_surface_score,
            "risk_rating": risk_rating,
            "severity_counts": severity_counts,
            "findings": findings,
            "recommendations": recommendations,
        }

    def summarize_network(self, host_assessments: list[dict]) -> dict:
        """Aggregate risk posture and prioritized recommendations across all scanned hosts."""
        all_findings = []
        severity_totals = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}

        for host in host_assessments:
            all_findings.extend(host.get("findings", []))
            for sev, count in (host.get("severity_counts") or {}).items():
                severity_totals[sev] = severity_totals.get(sev, 0) + count

        all_findings.sort(
            key=lambda item: (SEVERITY_ORDER.get(item["severity"], 0), item["score"]),
            reverse=True,
        )

        max_host_score = max(
            (h.get("attack_surface_score", 0) for h in host_assessments),
            default=0,
        )

        top_recommendations = list(dict.fromkeys(item["recommendation"] for item in all_findings))

        return {
            "total_hosts_assessed": len(host_assessments),
            "total_findings": len(all_findings),
            "severity_totals": severity_totals,
            "max_attack_surface_score": max_host_score,
            "prioritized_findings": all_findings,
            "top_recommendations": top_recommendations[:15],
        }
