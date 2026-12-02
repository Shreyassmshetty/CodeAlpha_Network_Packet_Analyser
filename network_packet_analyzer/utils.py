"""
Utility helpers for Network Packet Analyzer.

Handles environment/privilege diagnostics, CSV formula-injection sanitization,
safe packet metadata formatting, and interface discovery helpers.
"""

from __future__ import annotations

import csv
import ctypes
import io
import os
import platform
import socket
from typing import Any, Dict, Iterable, List, Optional


ALLOWED_PROTOCOLS = {"ALL", "TCP", "UDP", "ICMP", "DNS", "HTTP", "OTHER"}

CSV_COLUMNS = [
    "id",
    "timestamp",
    "source_ip",
    "destination_ip",
    "source_port",
    "destination_port",
    "protocol",
    "length",
    "info",
]


def is_privileged_user() -> bool:
    """Return True when running with administrator/root capture privileges."""
    system = platform.system().lower()
    if system == "windows":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:
            return False

    # POSIX systems (Linux / macOS): root has euid 0.
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return True

    # On Linux, non-root users may still have CAP_NET_RAW granted via setcap.
    if system == "linux":
        try:
            test_sock = socket.socket(
                socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003)
            )
            test_sock.close()
            return True
        except OSError:
            return False

    return False


def get_os_interfaces() -> List[Dict[str, Any]]:
    """Discover available OS network interfaces using Python standard library."""
    interfaces: List[Dict[str, Any]] = []
    if hasattr(socket, "if_nameindex"):
        try:
            for idx, name in socket.if_nameindex():
                interfaces.append(
                    {
                        "name": name,
                        "index": idx,
                        "is_loopback": name == "lo" or name.startswith("lo"),
                        "description": "Loopback interface"
                        if (name == "lo" or name.startswith("lo"))
                        else f"Network interface ({name})",
                    }
                )
        except OSError:
            pass
    return interfaces


def sanitize_csv_cell(value: Any) -> str:
    """Prevent spreadsheet formula injection in exported CSV cells."""
    text = "" if value is None else str(value)
    text = text.replace("\r", " ").replace("\n", " ")
    if text and text[0] in ("=", "+", "-", "@", "\t"):
        return f"'{text}"
    return text


def export_packets_to_csv(packets: Iterable[Dict[str, Any]]) -> str:
    """Serialize packet metadata dictionaries into RFC 4180 CSV text."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, quoting=csv.QUOTE_MINIMAL)
    writer.writerow(CSV_COLUMNS)
    for pkt in packets:
        writer.writerow([sanitize_csv_cell(pkt.get(col, "")) for col in CSV_COLUMNS])
    return buffer.getvalue()


def normalize_filter_params(
    protocol: Optional[str] = None,
    src_ip: Optional[str] = None,
    dst_ip: Optional[str] = None,
) -> Dict[str, str]:
    """Validate and normalize packet filtering parameters."""
    proto = (protocol or "ALL").strip().upper()
    if proto not in ALLOWED_PROTOCOLS:
        proto = "ALL"

    clean_src = (src_ip or "").strip()[:64]
    clean_dst = (dst_ip or "").strip()[:64]
    return {
        "protocol": proto,
        "src_ip": clean_src,
        "dst_ip": clean_dst,
    }


def matches_filters(
    packet: Dict[str, Any],
    protocol: str = "ALL",
    src_ip: str = "",
    dst_ip: str = "",
) -> bool:
    """Return True if packet metadata matches active protocol and IP filters."""
    if protocol != "ALL":
        pkt_proto = str(packet.get("protocol", "OTHER")).upper()
        if protocol == "OTHER":
            if pkt_proto in ("TCP", "UDP", "ICMP", "DNS", "HTTP"):
                return False
        elif pkt_proto != protocol:
            return False

    if src_ip:
        if src_ip.lower() not in str(packet.get("source_ip", "")).lower():
            return False

    if dst_ip:
        if dst_ip.lower() not in str(packet.get("destination_ip", "")).lower():
            return False

    return True


def format_tcp_flags(flags_str: str) -> str:
    """Map compact TCP flag letters to readable standard abbreviations."""
    mapping = {
        "F": "FIN",
        "S": "SYN",
        "R": "RST",
        "P": "PSH",
        "A": "ACK",
        "U": "URG",
        "E": "ECE",
        "C": "CWR",
    }
    names = [mapping[ch] for ch in str(flags_str) if ch in mapping]
    return ",".join(names) if names else "NONE"
