"""
Scapy-based Live Network Packet Capture Engine.

Captures network packets from an authorized local network interface using Scapy,
extracts strictly header-level metadata (never inspecting or exposing sensitive
payload contents, credentials, cookies, or private body data), and stores recent
packets in a thread-safe ring buffer.
"""

from __future__ import annotations

import platform
import threading
from collections import deque
from datetime import datetime, timezone
from typing import Any, Callable, Deque, Dict, List, Optional

from utils import format_tcp_flags, get_os_interfaces, is_privileged_user, matches_filters

# Attempt Scapy import safely so missing installation yields a structured error.
SCAPY_AVAILABLE = False
SCAPY_VERSION: Optional[str] = None
SCAPY_IMPORT_ERROR: Optional[str] = None

try:
    import scapy
    from scapy.all import (  # type: ignore[import-untyped]
        ARP,
        DNS,
        DNSQR,
        ICMP,
        ICMPv6EchoReply,
        ICMPv6EchoRequest,
        IP,
        IPv6,
        TCP,
        UDP,
        AsyncSniffer,
        Raw,
        conf,
        get_if_list,
    )

    SCAPY_AVAILABLE = True
    SCAPY_VERSION = getattr(scapy, "__version__", "unknown")
except Exception as exc:  # pragma: no cover - environment dependent
    SCAPY_IMPORT_ERROR = f"{type(exc).__name__}: {exc}"


# HTTP methods inspected strictly from the first request line (no headers/body).
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ")


def extract_safe_http_summary(payload_bytes: bytes) -> Optional[str]:
    """
    Detect HTTP traffic from the first line only.

    Privacy safeguard:
    - Never reads HTTP headers (Authorization, Cookie, Session tokens).
    - Never reads request or response bodies.
    - Strips query strings from request paths so tokens in URLs are not exposed.
    """
    if not payload_bytes:
        return None

    first_line_raw = payload_bytes.split(b"\r\n", 1)[0][:120]
    if first_line_raw.startswith(b"HTTP/"):
        try:
            parts = first_line_raw.decode("ascii", errors="ignore").split(" ", 2)
            version = parts[0] if len(parts) > 0 else "HTTP"
            status_code = parts[1] if len(parts) > 1 else ""
            reason = parts[2] if len(parts) > 2 else ""
            return f"{version} {status_code} {reason}".strip()
        except Exception:
            return "HTTP Response"

    for method in HTTP_METHODS:
        if first_line_raw.startswith(method):
            try:
                parts = first_line_raw.decode("ascii", errors="ignore").split(" ")
                verb = parts[0]
                raw_path = parts[1] if len(parts) > 1 else "/"
                # Strip query string parameters to avoid capturing sensitive tokens.
                safe_path = raw_path.split("?", 1)[0][:64]
                return f"{verb} {safe_path}"
            except Exception:
                return "HTTP Request"

    return None


class PacketAnalyzerEngine:
    """Thread-safe Scapy packet capture engine with header-only metadata analysis."""

    def __init__(self, max_packets: int = 2000) -> None:
        self._max_packets = max_packets
        self._lock = threading.Lock()
        self._packets: Deque[Dict[str, Any]] = deque(maxlen=max_packets)
        self._sniffer: Optional[Any] = None
        self._running: bool = False
        self._interface: Optional[str] = None
        self._started_at: Optional[str] = None
        self._last_error: Optional[Dict[str, str]] = None
        self._packet_counter: int = 0
        self._stats: Dict[str, int] = {
            "total": 0,
            "tcp": 0,
            "udp": 0,
            "icmp": 0,
            "dns": 0,
            "http": 0,
            "other": 0,
        }

    def get_environment_info(self) -> Dict[str, Any]:
        """Return real runtime diagnostics for Scapy, OS, and capture privileges."""
        return {
            "python_version": platform.python_version(),
            "os": platform.system(),
            "os_release": platform.release(),
            "scapy_available": SCAPY_AVAILABLE,
            "scapy_version": SCAPY_VERSION,
            "scapy_error": SCAPY_IMPORT_ERROR,
            "privileged": is_privileged_user(),
            "engine": "scapy",
        }

    def list_interfaces(self) -> List[Dict[str, Any]]:
        """List available network interfaces via Scapy (or OS fallback if Scapy missing)."""
        if SCAPY_AVAILABLE:
            results: List[Dict[str, Any]] = []
            try:
                if platform.system().lower() == "windows" and hasattr(conf, "ifaces"):
                    for iface in conf.ifaces.values():
                        name = getattr(iface, "name", None) or str(iface)
                        desc = getattr(iface, "description", "") or name
                        ip_addr = getattr(iface, "ip", "") or ""
                        results.append(
                            {
                                "name": name,
                                "description": desc,
                                "ip": ip_addr,
                                "is_loopback": "loopback" in desc.lower()
                                or name.lower().startswith("lo"),
                            }
                        )
                else:
                    for name in get_if_list():
                        is_lo = name == "lo" or name.startswith("lo")
                        results.append(
                            {
                                "name": name,
                                "description": "Loopback interface"
                                if is_lo
                                else f"Network interface ({name})",
                                "ip": "",
                                "is_loopback": is_lo,
                            }
                        )
                if results:
                    return results
            except Exception:
                pass

        return get_os_interfaces()

    def get_status(self) -> Dict[str, Any]:
        """Return capture state, active interface, counters, and any error details."""
        with self._lock:
            return {
                "running": self._running,
                "interface": self._interface,
                "started_at": self._started_at,
                "buffer_size": len(self._packets),
                "max_buffer": self._max_packets,
                "stats": dict(self._stats),
                "error": self._last_error,
                "environment": self.get_environment_info(),
            }

    def start_capture(
        self,
        interface: str,
        on_packet: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> Dict[str, Any]:
        """Start asynchronous live packet capture on the selected interface using Scapy."""
        if not SCAPY_AVAILABLE:
            error = {
                "code": "SCAPY_NOT_INSTALLED",
                "title": "Scapy is not installed",
                "message": (
                    "The Python 'scapy' package is required for live packet capture. "
                    f"Import error: {SCAPY_IMPORT_ERROR or 'ModuleNotFoundError'}"
                ),
                "remediation": (
                    "Install dependencies with `pip install -r requirements.txt`. "
                    "On Windows, also install Npcap (with WinPcap API-compatible mode)."
                ),
            }
            with self._lock:
                self._last_error = error
            return {"ok": False, "error": error}

        available = [iface["name"] for iface in self.list_interfaces()]
        if not interface or interface not in available:
            error = {
                "code": "INVALID_INTERFACE",
                "title": "Unavailable network interface",
                "message": (
                    f"Interface '{interface}' was not found on this host. "
                    f"Available interfaces: {', '.join(available) if available else 'none detected'}."
                ),
                "remediation": "Refresh the interface list and select an active, authorized interface.",
            }
            with self._lock:
                self._last_error = error
            return {"ok": False, "error": error}

        if not is_privileged_user():
            system = platform.system().lower()
            remediation = (
                "Run Command Prompt or PowerShell as Administrator and restart `python app.py`."
                if system == "windows"
                else "Run with root privileges (`sudo python3 app.py`) or grant CAP_NET_RAW to Python."
            )
            error = {
                "code": "INSUFFICIENT_PERMISSIONS",
                "title": "Administrator or root privileges required",
                "message": (
                    "Raw packet capture requires elevated OS permissions (root / CAP_NET_RAW on Linux/macOS, "
                    "or Administrator + Npcap on Windows)."
                ),
                "remediation": remediation,
            }
            with self._lock:
                self._last_error = error
            return {"ok": False, "error": error}

        with self._lock:
            if self._running:
                return {"ok": True, "message": f"Capture already running on {self._interface}."}
            self._last_error = None

        def _handle_packet(pkt: Any) -> None:
            try:
                record = self._parse_scapy_packet(pkt)
                if record is not None:
                    self._record_packet(record)
                    if on_packet is not None:
                        on_packet(record)
            except Exception:
                # Ignore individual malformed frames so the capture thread stays healthy.
                return

        try:
            sniffer = AsyncSniffer(
                iface=interface,
                prn=_handle_packet,
                store=False,
            )
            sniffer.start()
            with self._lock:
                self._sniffer = sniffer
                self._running = True
                self._interface = interface
                self._started_at = datetime.now(timezone.utc).isoformat()
                self._last_error = None
            return {
                "ok": True,
                "message": f"Live Scapy capture started on interface '{interface}'.",
                "interface": interface,
            }
        except PermissionError as exc:
            error = {
                "code": "PERMISSION_DENIED",
                "title": "Permission denied opening packet socket",
                "message": str(exc),
                "remediation": "Restart the Python server with sudo/root or Administrator privileges.",
            }
        except OSError as exc:
            error = {
                "code": "INTERFACE_ERROR",
                "title": "Failed to attach to network interface",
                "message": f"Could not open interface '{interface}': {exc}",
                "remediation": "Verify the interface is UP and supported by libpcap / Npcap.",
            }
        except Exception as exc:
            error = {
                "code": "CAPTURE_ERROR",
                "title": "Scapy capture error",
                "message": f"{type(exc).__name__}: {exc}",
                "remediation": "Verify Scapy and libpcap/Npcap installation, then try again.",
            }

        with self._lock:
            self._running = False
            self._sniffer = None
            self._last_error = error
        return {"ok": False, "error": error}

    def stop_capture(self) -> Dict[str, Any]:
        """Stop an active Scapy capture session cleanly."""
        with self._lock:
            sniffer = self._sniffer
            was_running = self._running
            iface = self._interface
            self._running = False
            self._sniffer = None

        if sniffer is not None and was_running:
            try:
                sniffer.stop()
            except Exception:
                pass
            return {"ok": True, "message": f"Capture stopped on interface '{iface}'."}

        return {"ok": True, "message": "Capture is already stopped."}

    def clear_packets(self) -> Dict[str, Any]:
        """Clear captured packet metadata and reset statistics."""
        with self._lock:
            self._packets.clear()
            self._packet_counter = 0
            self._stats = {
                "total": 0,
                "tcp": 0,
                "udp": 0,
                "icmp": 0,
                "dns": 0,
                "http": 0,
                "other": 0,
            }
        return {"ok": True, "message": "Captured packets and statistics cleared."}

    def get_packets(
        self,
        protocol: str = "ALL",
        src_ip: str = "",
        dst_ip: str = "",
        limit: int = 200,
    ) -> List[Dict[str, Any]]:
        """Return newest-first filtered packet metadata records."""
        bounded_limit = max(1, min(int(limit), self._max_packets))
        with self._lock:
            snapshot = list(self._packets)

        filtered: List[Dict[str, Any]] = []
        for pkt in reversed(snapshot):
            if matches_filters(pkt, protocol=protocol, src_ip=src_ip, dst_ip=dst_ip):
                filtered.append(pkt)
                if len(filtered) >= bounded_limit:
                    break
        return filtered

    def _record_packet(self, record: Dict[str, Any]) -> None:
        with self._lock:
            self._packet_counter += 1
            record["id"] = self._packet_counter
            self._packets.append(record)
            self._stats["total"] += 1
            proto = record["protocol"]
            if proto == "TCP":
                self._stats["tcp"] += 1
            elif proto == "UDP":
                self._stats["udp"] += 1
            elif proto == "ICMP":
                self._stats["icmp"] += 1
            elif proto == "DNS":
                self._stats["dns"] += 1
            elif proto == "HTTP":
                self._stats["http"] += 1
            else:
                self._stats["other"] += 1

    def _parse_scapy_packet(self, pkt: Any) -> Optional[Dict[str, Any]]:
        """
        Extract header-only network metadata from a Scapy packet.

        Strict privacy policy: Raw application payloads, form bodies, cookies,
        and authentication headers are never stored or transmitted.
        """
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        length = len(pkt)

        source_ip = "N/A"
        destination_ip = "N/A"
        source_port: Optional[int] = None
        destination_port: Optional[int] = None
        protocol = "OTHER"
        info_parts: List[str] = []
        ttl: Optional[int] = None
        ip_version: Optional[int] = None

        if pkt.haslayer(IP):
            ip_layer = pkt[IP]
            source_ip = str(ip_layer.src)
            destination_ip = str(ip_layer.dst)
            ttl = int(ip_layer.ttl)
            ip_version = 4
        elif pkt.haslayer(IPv6):
            ip6_layer = pkt[IPv6]
            source_ip = str(ip6_layer.src)
            destination_ip = str(ip6_layer.dst)
            ttl = int(ip6_layer.hlim)
            ip_version = 6
        elif pkt.haslayer(ARP):
            arp_layer = pkt[ARP]
            source_ip = str(arp_layer.psrc)
            destination_ip = str(arp_layer.pdst)
            op_label = "Who-has" if arp_layer.op == 1 else "Is-at"
            return {
                "id": 0,
                "timestamp": timestamp,
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "source_port": None,
                "destination_port": None,
                "protocol": "OTHER",
                "length": length,
                "ttl": None,
                "ip_version": None,
                "info": f"ARP {op_label} {destination_ip} (from {source_ip})",
            }
        else:
            # Non-IP link-layer frame (e.g., STP, LLDP)
            return {
                "id": 0,
                "timestamp": timestamp,
                "source_ip": getattr(pkt, "src", "Link-Layer"),
                "destination_ip": getattr(pkt, "dst", "Link-Layer"),
                "source_port": None,
                "destination_port": None,
                "protocol": "OTHER",
                "length": length,
                "ttl": None,
                "ip_version": None,
                "info": f"Link-layer frame ({pkt.name})",
            }

        # Transport & application protocol classification (headers only)
        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            source_port = int(tcp.sport)
            destination_port = int(tcp.dport)
            protocol = "TCP"
            flags = format_tcp_flags(str(tcp.flags))
            info_parts.append(f"[{flags}] Seq={tcp.seq} Win={tcp.window}")

            # Check DNS over TCP (port 53)
            if pkt.haslayer(DNS):
                protocol = "DNS"
                dns = pkt[DNS]
                qr_label = "Response" if dns.qr == 1 else "Query"
                qname = ""
                if dns.qdcount > 0 and pkt.haslayer(DNSQR):
                    try:
                        qname = pkt[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
                    except Exception:
                        qname = ""
                info_parts = [f"DNS {qr_label} {qname}".strip()]
            elif source_port in (80, 8080, 8000, 3000, 5000) or destination_port in (
                80,
                8080,
                8000,
                3000,
                5000,
            ):
                if pkt.haslayer(Raw):
                    http_line = extract_safe_http_summary(bytes(pkt[Raw].load))
                    if http_line:
                        protocol = "HTTP"
                        info_parts = [http_line if http_line.startswith("HTTP/") else f"HTTP {http_line}"]

        elif pkt.haslayer(UDP):
            udp = pkt[UDP]
            source_port = int(udp.sport)
            destination_port = int(udp.dport)
            protocol = "UDP"
            info_parts.append(f"UDP Len={udp.len}")

            if pkt.haslayer(DNS) or source_port == 53 or destination_port == 53:
                protocol = "DNS"
                if pkt.haslayer(DNS):
                    dns = pkt[DNS]
                    qr_label = "Response" if dns.qr == 1 else "Query"
                    qname = ""
                    if dns.qdcount > 0 and pkt.haslayer(DNSQR):
                        try:
                            qname = pkt[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
                        except Exception:
                            qname = ""
                    info_parts = [f"DNS {qr_label} {qname}".strip()]
                else:
                    info_parts = ["DNS packet (port 53)"]

        elif pkt.haslayer(ICMP):
            icmp = pkt[ICMP]
            protocol = "ICMP"
            icmp_types = {0: "Echo Reply", 3: "Destination Unreachable", 8: "Echo Request", 11: "Time Exceeded"}
            label = icmp_types.get(int(icmp.type), f"Type {icmp.type}")
            info_parts.append(f"ICMP {label} (Code {icmp.code})")

        elif pkt.haslayer(ICMPv6EchoRequest) or pkt.haslayer(ICMPv6EchoReply):
            protocol = "ICMP"
            label = "Echo Request" if pkt.haslayer(ICMPv6EchoRequest) else "Echo Reply"
            info_parts.append(f"ICMPv6 {label}")

        else:
            protocol = "OTHER"
            info_parts.append(f"IPv{ip_version or 4} protocol packet")

        return {
            "id": 0,
            "timestamp": timestamp,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "source_port": source_port,
            "destination_port": destination_port,
            "protocol": protocol,
            "length": length,
            "ttl": ttl,
            "ip_version": ip_version,
            "info": " · ".join(info_parts),
        }
