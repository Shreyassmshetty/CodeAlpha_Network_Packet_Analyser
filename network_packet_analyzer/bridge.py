"""
Python Live Capture Bridge for the Interactive Web Dashboard.

Communicates over newline-delimited JSON on stdin/stdout with `server.ts`.
- Default engine (`scapy`): Uses `PacketAnalyzerEngine` from `sniffer.py` strictly.
  If Scapy is not installed, reports the exact structured `SCAPY_NOT_INSTALLED` error.
- Optional explicit preview fallback (`raw_socket`): On Linux hosts where `pip`/Scapy
  is unavailable but Python has `AF_PACKET` raw socket access, parses real live OS
  network frames using Python's standard library `socket` + `struct` modules.
  NEVER generates or simulates fake packet data.
"""

from __future__ import annotations

import json
import platform
import select
import socket
import struct
import sys
import threading
from collections import deque
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional

from sniffer import (
    SCAPY_AVAILABLE,
    SCAPY_IMPORT_ERROR,
    SCAPY_VERSION,
    PacketAnalyzerEngine,
    extract_safe_http_summary,
)
from utils import (
    export_packets_to_csv,
    get_os_interfaces,
    is_privileged_user,
    matches_filters,
    normalize_filter_params,
)


def _supports_linux_af_packet() -> bool:
    if platform.system().lower() != "linux" or not hasattr(socket, "AF_PACKET"):
        return False
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        s.close()
        return True
    except OSError:
        return False


def _decode_dns_qname(payload: bytes, offset: int = 12) -> str:
    """Safely extract the first DNS query name without following malformed loops."""
    labels: List[str] = []
    pos = offset
    length = len(payload)
    steps = 0
    while pos < length and steps < 64:
        steps += 1
        label_len = payload[pos]
        if label_len == 0:
            break
        if (label_len & 0xC0) == 0xC0:
            break
        pos += 1
        if pos + label_len > length:
            break
        try:
            labels.append(payload[pos : pos + label_len].decode("ascii", errors="ignore"))
        except Exception:
            break
        pos += label_len
    return ".".join(labels)[:128]


def _tcp_flag_names(flag_bits: int) -> str:
    names: List[str] = []
    if flag_bits & 0x02:
        names.append("SYN")
    if flag_bits & 0x10:
        names.append("ACK")
    if flag_bits & 0x01:
        names.append("FIN")
    if flag_bits & 0x04:
        names.append("RST")
    if flag_bits & 0x08:
        names.append("PSH")
    if flag_bits & 0x20:
        names.append("URG")
    return ",".join(names) if names else "NONE"


class LinuxRawSocketEngine:
    """
    Real OS packet capture using Python stdlib AF_PACKET (Linux preview host fallback).
    Captures genuine live packets from the selected interface and extracts header-only metadata.
    """

    def __init__(self, max_packets: int = 2000) -> None:
        self._max_packets = max_packets
        self._lock = threading.Lock()
        self._packets: Deque[Dict[str, Any]] = deque(maxlen=max_packets)
        self._running = False
        self._interface: Optional[str] = None
        self._started_at: Optional[str] = None
        self._last_error: Optional[Dict[str, str]] = None
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._sock: Optional[socket.socket] = None
        self._counter = 0
        self._stats = {
            "total": 0,
            "tcp": 0,
            "udp": 0,
            "icmp": 0,
            "dns": 0,
            "http": 0,
            "other": 0,
        }

    def start_capture(self, interface: str) -> Dict[str, Any]:
        available = [i["name"] for i in get_os_interfaces()]
        if not interface or interface not in available:
            err = {
                "code": "INVALID_INTERFACE",
                "title": "Unavailable network interface",
                "message": f"Interface '{interface}' was not found on this host.",
                "remediation": "Refresh interfaces and choose an active interface.",
            }
            with self._lock:
                self._last_error = err
            return {"ok": False, "error": err}

        if not _supports_linux_af_packet():
            err = {
                "code": "INSUFFICIENT_PERMISSIONS",
                "title": "Raw socket privileges unavailable",
                "message": "Python could not open an AF_PACKET raw socket on this host.",
                "remediation": "Run locally with sudo/root privileges and Scapy installed.",
            }
            with self._lock:
                self._last_error = err
            return {"ok": False, "error": err}

        with self._lock:
            if self._running:
                return {"ok": True, "message": f"Capture already running on {self._interface}."}
            self._last_error = None

        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
            sock.bind((interface, 0))
            sock.setblocking(False)
        except OSError as exc:
            err = {
                "code": "INTERFACE_ERROR",
                "title": "Failed to bind network interface",
                "message": f"Could not bind AF_PACKET socket to '{interface}': {exc}",
                "remediation": "Choose an active interface (such as eth2 or lo).",
            }
            with self._lock:
                self._last_error = err
            return {"ok": False, "error": err}

        self._stop_event.clear()
        with self._lock:
            self._sock = sock
            self._running = True
            self._interface = interface
            self._started_at = datetime.now(timezone.utc).isoformat()

        thread = threading.Thread(target=self._capture_loop, args=(sock,), daemon=True)
        self._thread = thread
        thread.start()
        return {
            "ok": True,
            "message": f"Live Python AF_PACKET capture started on '{interface}'.",
            "interface": interface,
        }

    def stop_capture(self) -> Dict[str, Any]:
        self._stop_event.set()
        with self._lock:
            sock = self._sock
            iface = self._interface
            self._running = False
            self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=1.5)
            self._thread = None
        return {"ok": True, "message": f"Capture stopped on '{iface or 'interface'}'."}

    def clear_packets(self) -> Dict[str, Any]:
        with self._lock:
            self._packets.clear()
            self._counter = 0
            self._stats = {
                "total": 0,
                "tcp": 0,
                "udp": 0,
                "icmp": 0,
                "dns": 0,
                "http": 0,
                "other": 0,
            }
        return {"ok": True, "message": "Captured packets cleared."}

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "running": self._running,
                "interface": self._interface,
                "started_at": self._started_at,
                "buffer_size": len(self._packets),
                "max_buffer": self._max_packets,
                "stats": dict(self._stats),
                "error": self._last_error,
            }

    def get_packets(
        self, protocol: str = "ALL", src_ip: str = "", dst_ip: str = "", limit: int = 200
    ) -> List[Dict[str, Any]]:
        bounded = max(1, min(int(limit), self._max_packets))
        with self._lock:
            snapshot = list(self._packets)
        out: List[Dict[str, Any]] = []
        for pkt in reversed(snapshot):
            if matches_filters(pkt, protocol=protocol, src_ip=src_ip, dst_ip=dst_ip):
                out.append(pkt)
                if len(out) >= bounded:
                    break
        return out

    def _capture_loop(self, sock: socket.socket) -> None:
        while not self._stop_event.is_set():
            try:
                ready, _, _ = select.select([sock], [], [], 0.25)
                if not ready:
                    continue
                raw_data, addr = sock.recvfrom(65535)
                record = self._parse_frame(raw_data, addr)
                if record is not None:
                    self._record(record)
            except OSError:
                if self._stop_event.is_set():
                    break
            except Exception:
                continue

    def _record(self, record: Dict[str, Any]) -> None:
        with self._lock:
            self._counter += 1
            record["id"] = self._counter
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

    def _parse_frame(self, data: bytes, addr: Any) -> Optional[Dict[str, Any]]:
        # On Linux loopback, AF_PACKET delivers each packet twice (PACKET_OUTGOING=4 and PACKET_HOST=0).
        if (
            isinstance(addr, tuple)
            and len(addr) > 2
            and addr[0] == "lo"
            and addr[2] == 4
        ):
            return None

        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        total_len = len(data)
        if total_len < 14:
            return None

        # Detect whether frame has an Ethernet header or raw L3 IP header (e.g. TUN/L3 interfaces)
        proto_num = addr[1] if isinstance(addr, tuple) and len(addr) > 1 else 0
        ip_offset = 14
        eth_proto = struct.unpack("!H", data[12:14])[0]

        if proto_num == 0x0800 and (data[0] >> 4) == 4 and eth_proto != 0x0800:
            eth_proto = 0x0800
            ip_offset = 0
        elif proto_num == 0x86DD and (data[0] >> 4) == 6 and eth_proto != 0x86DD:
            eth_proto = 0x86DD
            ip_offset = 0

        if eth_proto == 0x0806 and total_len >= 42:
            arp_op = struct.unpack("!H", data[20:22])[0]
            src_ip = socket.inet_ntoa(data[28:32])
            dst_ip = socket.inet_ntoa(data[38:42])
            label = "Who-has" if arp_op == 1 else "Is-at"
            return {
                "id": 0,
                "timestamp": timestamp,
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "source_port": None,
                "destination_port": None,
                "protocol": "OTHER",
                "length": total_len,
                "ttl": None,
                "ip_version": None,
                "info": f"ARP {label} {dst_ip}",
            }

        source_ip = "N/A"
        destination_ip = "N/A"
        ip_proto = 0
        ttl: Optional[int] = None
        ip_version: Optional[int] = None
        l4_offset = ip_offset

        if eth_proto == 0x0800 and total_len >= ip_offset + 20:
            ver_ihl = data[ip_offset]
            ip_version = ver_ihl >> 4
            ihl = (ver_ihl & 0x0F) * 4
            if ip_version != 4 or ihl < 20 or total_len < ip_offset + ihl:
                return None
            ttl = data[ip_offset + 8]
            ip_proto = data[ip_offset + 9]
            source_ip = socket.inet_ntoa(data[ip_offset + 12 : ip_offset + 16])
            destination_ip = socket.inet_ntoa(data[ip_offset + 16 : ip_offset + 20])
            l4_offset = ip_offset + ihl
        elif eth_proto == 0x86DD and total_len >= ip_offset + 40:
            ip_version = 6
            ip_proto = data[ip_offset + 6]
            ttl = data[ip_offset + 7]
            source_ip = socket.inet_ntop(socket.AF_INET6, data[ip_offset + 8 : ip_offset + 24])
            destination_ip = socket.inet_ntop(socket.AF_INET6, data[ip_offset + 24 : ip_offset + 40])
            l4_offset = ip_offset + 40
        else:
            return {
                "id": 0,
                "timestamp": timestamp,
                "source_ip": "Link-Layer",
                "destination_ip": "Link-Layer",
                "source_port": None,
                "destination_port": None,
                "protocol": "OTHER",
                "length": total_len,
                "ttl": None,
                "ip_version": None,
                "info": f"Ethernet frame (EtherType 0x{eth_proto:04x})",
            }

        source_port: Optional[int] = None
        destination_port: Optional[int] = None
        protocol = "OTHER"
        info = f"IPv{ip_version} proto {ip_proto}"

        if ip_proto == 6 and total_len >= l4_offset + 20:
            sport, dport, seq, _ack, offset_res, flags, window = struct.unpack(
                "!HHLLBBH", data[l4_offset : l4_offset + 16]
            )
            source_port = sport
            destination_port = dport
            tcp_hdr_len = max(20, (offset_res >> 4) * 4)
            protocol = "TCP"
            info = f"[{_tcp_flag_names(flags)}] Seq={seq} Win={window}"
            payload = data[l4_offset + tcp_hdr_len :] if l4_offset + tcp_hdr_len <= total_len else b""

            if sport == 53 or dport == 53:
                protocol = "DNS"
                info = "DNS over TCP (port 53)"
            elif payload and (
                sport in (80, 8080, 8000, 3000, 5000) or dport in (80, 8080, 8000, 3000, 5000)
            ):
                http_line = extract_safe_http_summary(payload)
                if http_line:
                    protocol = "HTTP"
                    info = http_line if http_line.startswith("HTTP/") else f"HTTP {http_line}"

        elif ip_proto == 17 and total_len >= l4_offset + 8:
            sport, dport, udp_len, _cksum = struct.unpack("!HHHH", data[l4_offset : l4_offset + 8])
            source_port = sport
            destination_port = dport
            protocol = "UDP"
            info = f"UDP Len={udp_len}"
            payload = data[l4_offset + 8 :]
            if sport == 53 or dport == 53:
                protocol = "DNS"
                if len(payload) >= 12:
                    flags = struct.unpack("!H", payload[2:4])[0]
                    is_resp = bool(flags & 0x8000)
                    qname = _decode_dns_qname(payload, 12)
                    info = f"DNS {'Response' if is_resp else 'Query'} {qname}".strip()
                else:
                    info = "DNS packet (port 53)"

        elif ip_proto in (1, 58) and total_len >= l4_offset + 4:
            icmp_type, icmp_code = struct.unpack("!BB", data[l4_offset : l4_offset + 2])
            protocol = "ICMP"
            if ip_proto == 1:
                names = {0: "Echo Reply", 3: "Destination Unreachable", 8: "Echo Request", 11: "Time Exceeded"}
                info = f"ICMP {names.get(icmp_type, f'Type {icmp_type}')} (Code {icmp_code})"
            else:
                info = f"ICMPv6 Type {icmp_type} (Code {icmp_code})"

        return {
            "id": 0,
            "timestamp": timestamp,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "source_port": source_port,
            "destination_port": destination_port,
            "protocol": protocol,
            "length": total_len,
            "ttl": ttl,
            "ip_version": ip_version,
            "info": info,
        }


class BridgeController:
    """Routes commands between the Scapy engine and optional Linux AF_PACKET preview fallback."""

    def __init__(self) -> None:
        self.scapy_engine = PacketAnalyzerEngine(max_packets=2000)
        self.raw_engine = LinuxRawSocketEngine(max_packets=2000)
        self.active_mode = (
            "scapy" if SCAPY_AVAILABLE else ("raw_socket" if _supports_linux_af_packet() else "scapy")
        )

    def _current_engine(self):
        return self.scapy_engine if self.active_mode == "scapy" else self.raw_engine

    def get_environment(self) -> Dict[str, Any]:
        return {
            "python_version": platform.python_version(),
            "os": platform.system(),
            "os_release": platform.release(),
            "scapy_available": SCAPY_AVAILABLE,
            "scapy_version": SCAPY_VERSION,
            "scapy_error": SCAPY_IMPORT_ERROR,
            "privileged": is_privileged_user(),
            "raw_socket_fallback_available": _supports_linux_af_packet(),
            "active_engine": self.active_mode,
        }

    def handle_command(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        action = cmd.get("action")

        if action == "interfaces":
            return {
                "ok": True,
                "interfaces": self.scapy_engine.list_interfaces(),
                "environment": self.get_environment(),
            }

        if action == "status":
            status = self._current_engine().get_status()
            status["environment"] = self.get_environment()
            return {"ok": True, **status}

        if action == "start":
            iface = str(cmd.get("interface", "")).strip()
            requested_engine = str(cmd.get("engine", "scapy")).strip().lower()
            if requested_engine not in ("scapy", "raw_socket"):
                requested_engine = "scapy"

            # Stop the other engine if switching modes
            self.scapy_engine.stop_capture()
            self.raw_engine.stop_capture()
            self.active_mode = requested_engine

            result = self._current_engine().start_capture(iface)
            result["environment"] = self.get_environment()
            return result

        if action == "stop":
            self.scapy_engine.stop_capture()
            self.raw_engine.stop_capture()
            return {
                "ok": True,
                "message": "Capture stopped.",
                "environment": self.get_environment(),
            }

        if action == "clear":
            self.scapy_engine.clear_packets()
            self.raw_engine.clear_packets()
            return {"ok": True, "message": "Captured packets and counters cleared."}

        if action == "packets":
            filters = normalize_filter_params(
                protocol=cmd.get("protocol"),
                src_ip=cmd.get("src_ip"),
                dst_ip=cmd.get("dst_ip"),
            )
            try:
                limit = int(cmd.get("limit", 150))
            except (TypeError, ValueError):
                limit = 150

            eng = self._current_engine()
            status = eng.get_status()
            packets = eng.get_packets(
                protocol=filters["protocol"],
                src_ip=filters["src_ip"],
                dst_ip=filters["dst_ip"],
                limit=limit,
            )
            return {
                "ok": True,
                "packets": packets,
                "stats": status["stats"],
                "running": status["running"],
                "interface": status["interface"],
                "started_at": status["started_at"],
                "buffer_size": status["buffer_size"],
                "max_buffer": status["max_buffer"],
                "error": status["error"],
                "filters": filters,
                "environment": self.get_environment(),
            }

        if action == "export":
            filters = normalize_filter_params(
                protocol=cmd.get("protocol"),
                src_ip=cmd.get("src_ip"),
                dst_ip=cmd.get("dst_ip"),
            )
            packets = self._current_engine().get_packets(
                protocol=filters["protocol"],
                src_ip=filters["src_ip"],
                dst_ip=filters["dst_ip"],
                limit=2000,
            )
            return {
                "ok": True,
                "csv": export_packets_to_csv(packets),
                "count": len(packets),
            }

        return {"ok": False, "error": {"code": "UNKNOWN_ACTION", "title": "Unknown action", "message": str(action)}}


def main() -> None:
    controller = BridgeController()
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        req_id = None
        try:
            payload = json.loads(line)
            req_id = payload.get("req_id")
            response = controller.handle_command(payload)
        except Exception as exc:
            response = {
                "ok": False,
                "error": {
                    "code": "BRIDGE_ERROR",
                    "title": "Python capture bridge error",
                    "message": f"{type(exc).__name__}: {exc}",
                },
            }
        response["req_id"] = req_id
        sys.stdout.write(json.dumps(response) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
