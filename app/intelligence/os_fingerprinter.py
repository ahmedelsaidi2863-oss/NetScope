"""Heuristic Multi-Signal Operating System & Host Role Fingerprinter."""


class OSFingerprinter:
    """
    Infers target operating system family, likely distribution/edition, and network role
    by correlating ICMP TTL, MAC OUI vendor, open port profiles, and service banners.
    """

    def fingerprint(
        self,
        host_info: dict,
        ports: list[dict],
        enumerations: list[dict] | None = None,
    ) -> dict:
        scores = {"Linux/Unix": 0, "Windows": 0, "Network/Embedded": 0}
        evidence: list[str] = []
        distro_hints: list[str] = []

        # 1. ICMP TTL signal
        ttl = host_info.get("ttl")
        if isinstance(ttl, int) and ttl > 0:
            if ttl <= 64:
                scores["Linux/Unix"] += 30
                scores["Network/Embedded"] += 10
                evidence.append(f"ICMP TTL={ttl} (<=64 typical of Linux/Unix)")
            elif ttl <= 128:
                scores["Windows"] += 40
                evidence.append(f"ICMP TTL={ttl} (65-128 typical of Windows)")
            else:
                scores["Network/Embedded"] += 35
                evidence.append(f"ICMP TTL={ttl} (>128 typical of Solaris/Cisco/network appliance)")

        # 2. MAC OUI Vendor signal
        vendor = host_info.get("vendor")
        if vendor:
            evidence.append(f"MAC OUI Vendor: {vendor}")

        # 3. Port Profile signals
        open_tcp = {
            p["port"]
            for p in ports
            if p.get("protocol", "TCP").upper() == "TCP" and p.get("state") == "OPEN"
        }

        if 135 in open_tcp or 3389 in open_tcp or 5985 in open_tcp:
            scores["Windows"] += 35
            evidence.append("Windows-characteristic ports open (135/3389/5985)")

        if {22, 111, 2049} & open_tcp:
            matched = sorted({22, 111, 2049, 512, 513, 514, 3632} & open_tcp)
            scores["Linux/Unix"] += 25
            evidence.append(f"Unix/Linux ports open: {matched}")

        if 445 in open_tcp and 135 not in open_tcp and 22 in open_tcp:
            scores["Linux/Unix"] += 15
            evidence.append("SMB (445) without MSRPC (135) alongside SSH (22) suggests Samba on Linux")

        # 4. Banner and Version signals
        combined_text = " ".join(
            str(item.get(field) or "")
            for item in ports
            for field in ("banner", "version")
        )
        if enumerations:
            for enum_item in enumerations:
                combined_text += " " + str(enum_item.get("summary") or "")
                details = enum_item.get("details") or {}
                combined_text += " " + str(details.get("server") or "")
                combined_text += " " + str(details.get("syst") or "")

        lower_text = combined_text.lower()
        linux_markers = [
            ("ubuntu", "Ubuntu Linux"),
            ("debian", "Debian Linux"),
            ("centos", "CentOS Linux"),
            ("red hat", "Red Hat Enterprise Linux"),
            ("kali", "Kali Linux"),
            ("openssh", "Linux/Unix OpenSSH"),
            ("vsftpd", "Linux/Unix vsFTPd"),
            ("samba", "Linux Samba"),
            ("unix", "Unix-like system"),
            ("postfix", "Linux/Unix Postfix"),
            ("apache/", "Unix/Apache HTTP"),
        ]
        windows_markers = [
            ("microsoft-iis", "Microsoft IIS / Windows Server"),
            ("windows", "Microsoft Windows"),
            ("win32", "Microsoft Windows"),
            ("win64", "Microsoft Windows"),
        ]

        for marker, label in linux_markers:
            if marker in lower_text:
                scores["Linux/Unix"] += 20
                distro_hints.append(label)

        for marker, label in windows_markers:
            if marker in lower_text:
                scores["Windows"] += 30
                distro_hints.append(label)

        if distro_hints:
            evidence.append("Banner OS markers: " + ", ".join(dict.fromkeys(distro_hints)))

        best_family = max(scores, key=lambda key: scores[key])
        top_score = scores[best_family]

        if top_score == 0:
            os_family = "Unknown"
            os_guess = "Insufficient telemetry for OS fingerprint"
            confidence = 15
        else:
            os_family = best_family
            total = sum(scores.values()) or 1
            confidence = min(98, max(35, int((top_score / total) * 85 + min(top_score, 40) * 0.4)))
            if distro_hints:
                os_guess = " / ".join(dict.fromkeys(distro_hints[:2]))
            elif os_family == "Linux/Unix":
                os_guess = "Linux / Unix-like Host"
            elif os_family == "Windows":
                os_guess = "Microsoft Windows Host"
            else:
                os_guess = "Network Appliance / Embedded OS"

        role = self._infer_role(open_tcp, lower_text)

        return {
            "ip": host_info.get("ip"),
            "os_family": os_family,
            "os_guess": os_guess,
            "confidence": confidence,
            "device_role": role,
            "evidence": evidence,
        }

    @staticmethod
    def _infer_role(open_tcp: set[int], banner_text: str) -> str:
        roles = []
        if {80, 443, 8080, 8180, 8443} & open_tcp:
            roles.append("Web Server")
        if {3306, 5432, 1433, 1521, 6379, 27017} & open_tcp:
            roles.append("Database Server")
        if {21, 139, 445, 2049} & open_tcp:
            roles.append("File Server")
        if {25, 110, 143, 465, 587, 993, 995} & open_tcp:
            roles.append("Mail Server")
        if 53 in open_tcp:
            roles.append("DNS Server")
        if {23, 512, 513, 514, 1524, 3632, 5900} & open_tcp:
            roles.append("Legacy/Remote Admin Host")
        if "metasploitable" in banner_text or 1524 in open_tcp:
            return "Intentionally Vulnerable Lab Target (Multi-Service)"

        return ", ".join(roles) if roles else "General Network Host"
