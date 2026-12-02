"""
Flask Web Server for Network Packet Analyzer (CodeAlpha Cyber Security Internship).

Serves the cybersecurity monitoring dashboard and exposes REST API endpoints
backed exclusively by the Python/Scapy capture engine in `sniffer.py`.

Run locally with appropriate capture permissions:
  Linux/macOS: sudo python3 app.py
  Windows (Admin PowerShell): python app.py
"""

from __future__ import annotations

import atexit
import os
from datetime import datetime, timezone

from flask import Flask, Response, jsonify, render_template, request

from sniffer import PacketAnalyzerEngine
from utils import export_packets_to_csv, normalize_filter_params

app = Flask(__name__)
engine = PacketAnalyzerEngine(max_packets=2000)


@atexit.register
def _shutdown_sniffer() -> None:
    engine.stop_capture()


@app.route("/")
def index() -> str:
    return render_template("index.html")


@app.route("/api/interfaces", methods=["GET"])
def api_interfaces():
    interfaces = engine.list_interfaces()
    return jsonify(
        {
            "ok": True,
            "interfaces": interfaces,
            "environment": engine.get_environment_info(),
        }
    )


@app.route("/api/status", methods=["GET"])
def api_status():
    return jsonify({"ok": True, **engine.get_status()})


@app.route("/api/start", methods=["POST"])
def api_start():
    payload = request.get_json(silent=True) or {}
    interface = str(payload.get("interface", "")).strip()
    result = engine.start_capture(interface=interface)
    status_code = 200 if result.get("ok") else 400
    return jsonify(result), status_code


@app.route("/api/stop", methods=["POST"])
def api_stop():
    result = engine.stop_capture()
    return jsonify(result)


@app.route("/api/clear", methods=["POST"])
def api_clear():
    result = engine.clear_packets()
    return jsonify(result)


@app.route("/api/packets", methods=["GET"])
def api_packets():
    filters = normalize_filter_params(
        protocol=request.args.get("protocol"),
        src_ip=request.args.get("src_ip"),
        dst_ip=request.args.get("dst_ip"),
    )
    try:
        limit = int(request.args.get("limit", "150"))
    except ValueError:
        limit = 150

    packets = engine.get_packets(
        protocol=filters["protocol"],
        src_ip=filters["src_ip"],
        dst_ip=filters["dst_ip"],
        limit=limit,
    )
    status = engine.get_status()
    return jsonify(
        {
            "ok": True,
            "packets": packets,
            "stats": status["stats"],
            "running": status["running"],
            "interface": status["interface"],
            "error": status["error"],
            "filters": filters,
        }
    )


@app.route("/api/export", methods=["GET"])
def api_export():
    filters = normalize_filter_params(
        protocol=request.args.get("protocol"),
        src_ip=request.args.get("src_ip"),
        dst_ip=request.args.get("dst_ip"),
    )
    packets = engine.get_packets(
        protocol=filters["protocol"],
        src_ip=filters["src_ip"],
        dst_ip=filters["dst_ip"],
        limit=2000,
    )
    csv_data = export_packets_to_csv(packets)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"captured_packets_{stamp}.csv"
    return Response(
        csv_data,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


if __name__ == "__main__":
    # Bind strictly to localhost by default so capture controls are not exposed to LAN.
    host = os.environ.get("ANALYZER_HOST", "127.0.0.1")
    try:
        port = int(os.environ.get("ANALYZER_PORT", "5000"))
    except ValueError:
        port = 5000
    print(f"[Network Packet Analyzer] Listening on http://{host}:{port}")
    print("[Notice] Capture traffic only on networks where you have explicit authorization.")
    app.run(host=host, port=port, debug=False, threaded=True)
