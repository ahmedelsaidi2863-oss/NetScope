"""Offline MAC OUI vendor lookup helper for NetScope."""

OUI_VENDORS = {
    "00:0c:29": "VMware, Inc.",
    "00:50:56": "VMware, Inc.",
    "00:05:69": "VMware, Inc.",
    "00:1c:14": "VMware, Inc.",
    "08:00:27": "Oracle VirtualBox",
    "0a:00:27": "Oracle VirtualBox",
    "52:54:00": "QEMU / KVM",
    "00:15:5d": "Microsoft Hyper-V",
    "00:1c:42": "Parallels, Inc.",
    "00:16:3e": "XenSource / Xen",
    "02:42:ac": "Docker Container",
    "b8:27:eb": "Raspberry Pi Foundation",
    "dc:a6:32": "Raspberry Pi Trading",
    "e4:5f:01": "Raspberry Pi Trading",
    "00:1a:2b": "Ayecom / Cisco",
    "00:1b:21": "Intel Corporate",
    "00:1e:67": "Intel Corporate",
    "3c:fd:fe": "Intel Corporate",
    "a4:bf:01": "Intel Corporate",
    "f4:4d:30": "Intel Corporate",
    "00:e0:4c": "Realtek Semiconductor",
    "54:04:a6": "ASUSTek Computer",
    "ac:22:0b": "ASUSTek Computer",
    "18:d6:c7": "TP-Link Technologies",
    "50:c7:bf": "TP-Link Technologies",
    "c0:25:e9": "TP-Link Technologies",
    "d8:0d:17": "TP-Link Technologies",
    "00:09:5b": "NETGEAR",
    "20:4e:7f": "NETGEAR",
    "a0:04:60": "NETGEAR",
    "00:17:88": "Philips Lighting",
    "00:04:96": "Extreme Networks",
    "00:00:0c": "Cisco Systems",
    "00:1b:d5": "Cisco Systems",
    "00:26:cb": "Cisco Systems",
    "f0:18:98": "Apple, Inc.",
    "a4:83:e7": "Apple, Inc.",
    "3c:22:fb": "Apple, Inc.",
    "fc:fb:fb": "Cisco Systems",
    "d4:be:d9": "Dell Inc.",
    "14:fe:b5": "Dell Inc.",
    "3c:d9:2b": "Hewlett Packard",
    "70:5a:0f": "Hewlett Packard",
    "98:fa:9b": "LCFC / Lenovo",
    "c8:d9:d2": "Hewlett Packard",
}


def lookup_vendor(mac: str | None) -> str | None:
    """Return hardware/hypervisor vendor name from a MAC address OUI prefix."""
    if not mac or not isinstance(mac, str):
        return None

    normalized = mac.strip().lower().replace("-", ":")
    parts = normalized.split(":")
    if len(parts) < 3:
        return None

    prefix = ":".join(part.zfill(2) for part in parts[:3])
    return OUI_VENDORS.get(prefix)
