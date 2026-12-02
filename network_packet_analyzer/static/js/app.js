/**
 * Frontend controller for Network Packet Analyzer (Flask + Scapy).
 *
 * Note: Web browsers cannot directly capture raw network frames. This script
 * communicates strictly with the local Python/Flask API, which delegates live
 * packet capture to Scapy in `sniffer.py`.
 */

(() => {
  "use strict";

  const state = {
    running: false,
    protocol: "ALL",
    srcIp: "",
    dstIp: "",
    pollTimer: null,
  };

  const els = {
    interfaceSelect: document.getElementById("interfaceSelect"),
    refreshIfacesBtn: document.getElementById("refreshIfacesBtn"),
    startBtn: document.getElementById("startBtn"),
    stopBtn: document.getElementById("stopBtn"),
    clearBtn: document.getElementById("clearBtn"),
    exportBtn: document.getElementById("exportBtn"),
    captureStateText: document.getElementById("captureStateText"),
    errorBanner: document.getElementById("errorBanner"),
    errorTitle: document.getElementById("errorTitle"),
    errorMessage: document.getElementById("errorMessage"),
    errorRemediation: document.getElementById("errorRemediation"),
    dismissErrorBtn: document.getElementById("dismissErrorBtn"),
    statTotal: document.getElementById("statTotal"),
    statTcp: document.getElementById("statTcp"),
    statUdp: document.getElementById("statUdp"),
    statIcmp: document.getElementById("statIcmp"),
    statApp: document.getElementById("statApp"),
    statOther: document.getElementById("statOther"),
    srcIpInput: document.getElementById("srcIpInput"),
    dstIpInput: document.getElementById("dstIpInput"),
    resetFiltersBtn: document.getElementById("resetFiltersBtn"),
    tableCountMeta: document.getElementById("tableCountMeta"),
    packetTableBody: document.getElementById("packetTableBody"),
    protoTabs: Array.from(document.querySelectorAll(".proto-tab")),
  };

  function showError(err) {
    if (!err) return;
    els.errorTitle.textContent = err.title || "Capture Error";
    els.errorMessage.textContent = err.message || "An unexpected error occurred.";
    els.errorRemediation.textContent = err.remediation || "";
    els.errorBanner.classList.remove("hidden");
  }

  function hideError() {
    els.errorBanner.classList.add("hidden");
  }

  function updateCaptureUI(running, activeInterface) {
    state.running = Boolean(running);
    els.startBtn.disabled = state.running;
    els.stopBtn.disabled = !state.running;
    els.interfaceSelect.disabled = state.running;

    if (state.running) {
      els.captureStateText.textContent = activeInterface
        ? `Capturing on ${activeInterface}`
        : "Capturing";
      els.captureStateText.classList.add("active");
    } else {
      els.captureStateText.textContent = "Idle";
      els.captureStateText.classList.remove("active");
    }
  }

  function updateStats(stats) {
    if (!stats) return;
    els.statTotal.textContent = Number(stats.total || 0).toLocaleString();
    els.statTcp.textContent = Number(stats.tcp || 0).toLocaleString();
    els.statUdp.textContent = Number(stats.udp || 0).toLocaleString();
    els.statIcmp.textContent = Number(stats.icmp || 0).toLocaleString();
    els.statApp.textContent = Number((stats.dns || 0) + (stats.http || 0)).toLocaleString();
    els.statOther.textContent = Number(stats.other || 0).toLocaleString();
  }

  function protocolClass(protocol) {
    const key = String(protocol || "OTHER").toLowerCase();
    return `proto-${key}`;
  }

  function renderPackets(packets) {
    // Use DOM nodes + textContent exclusively to prevent XSS from packet headers.
    els.packetTableBody.replaceChildren();
    els.tableCountMeta.textContent = `${packets.length} packets displayed`;

    if (!packets.length) {
      const tr = document.createElement("tr");
      tr.className = "empty-row";
      const td = document.createElement("td");
      td.colSpan = 9;
      td.textContent = state.running
        ? "Listening for live packets matching your active filters..."
        : "No packets captured yet. Select an authorized network interface and click Start Capture.";
      tr.appendChild(td);
      els.packetTableBody.appendChild(tr);
      return;
    }

    const fragment = document.createDocumentFragment();
    for (const pkt of packets) {
      const tr = document.createElement("tr");

      const cols = [
        { text: String(pkt.id ?? ""), cls: "mono muted" },
        { text: String(pkt.timestamp ?? ""), cls: "mono" },
        { text: String(pkt.protocol ?? "OTHER"), cls: `mono ${protocolClass(pkt.protocol)}` },
        { text: String(pkt.source_ip ?? "N/A"), cls: "mono" },
        { text: pkt.source_port != null ? String(pkt.source_port) : "—", cls: "mono muted" },
        { text: String(pkt.destination_ip ?? "N/A"), cls: "mono" },
        { text: pkt.destination_port != null ? String(pkt.destination_port) : "—", cls: "mono muted" },
        { text: String(pkt.length ?? 0), cls: "mono num-col" },
        { text: String(pkt.info ?? ""), cls: "info-cell" },
      ];

      for (const col of cols) {
        const td = document.createElement("td");
        td.textContent = col.text;
        td.className = col.cls;
        if (col.cls.includes("info-cell")) {
          td.title = col.text;
        }
        tr.appendChild(td);
      }

      fragment.appendChild(tr);
    }

    els.packetTableBody.appendChild(fragment);
  }

  async function loadInterfaces() {
    try {
      const res = await fetch("/api/interfaces");
      const data = await res.json();
      const interfaces = data.interfaces || [];
      const current = els.interfaceSelect.value;

      els.interfaceSelect.replaceChildren();
      if (!interfaces.length) {
        const opt = document.createElement("option");
        opt.value = "";
        opt.textContent = "No network interfaces detected";
        els.interfaceSelect.appendChild(opt);
      } else {
        for (const iface of interfaces) {
          const opt = document.createElement("option");
          opt.value = iface.name;
          opt.textContent = iface.description
            ? `${iface.name} — ${iface.description}`
            : iface.name;
          els.interfaceSelect.appendChild(opt);
        }
        if (current && interfaces.some((i) => i.name === current)) {
          els.interfaceSelect.value = current;
        }
      }

      if (data.environment && !data.environment.scapy_available) {
        showError({
          title: "Scapy is not installed",
          message: data.environment.scapy_error || "Python package 'scapy' could not be imported.",
          remediation: "Run `pip install -r requirements.txt` and restart the Flask server.",
        });
      } else if (data.environment && !data.environment.privileged) {
        showError({
          title: "Elevated privileges required for live capture",
          message: "The Flask server is not running with root/Administrator privileges.",
          remediation: "Restart locally using `sudo python3 app.py` (Linux/macOS) or Administrator PowerShell (Windows).",
        });
      }
    } catch (err) {
      showError({
        title: "Cannot reach Flask backend",
        message: String(err),
        remediation: "Ensure `app.py` is running locally.",
      });
    }
  }

  async function fetchPackets() {
    const params = new URLSearchParams({
      protocol: state.protocol,
      src_ip: state.srcIp,
      dst_ip: state.dstIp,
      limit: "150",
    });

    try {
      const res = await fetch(`/api/packets?${params.toString()}`);
      const data = await res.json();
      if (!data.ok) return;

      updateCaptureUI(data.running, data.interface);
      updateStats(data.stats);
      renderPackets(data.packets || []);
      if (data.error) {
        showError(data.error);
      }
    } catch (_err) {
      // Transient polling errors are ignored until next cycle
    }
  }

  async function startCapture() {
    hideError();
    const iface = els.interfaceSelect.value;
    if (!iface) {
      showError({
        title: "No interface selected",
        message: "Please select an available network interface before starting capture.",
        remediation: "Click Refresh to re-scan local network interfaces.",
      });
      return;
    }

    try {
      const res = await fetch("/api/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ interface: iface }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        showError(data.error || { title: "Failed to start capture", message: data.message });
        return;
      }
      updateCaptureUI(true, iface);
      fetchPackets();
    } catch (err) {
      showError({ title: "Start request failed", message: String(err) });
    }
  }

  async function stopCapture() {
    try {
      await fetch("/api/stop", { method: "POST" });
      updateCaptureUI(false, null);
      fetchPackets();
    } catch (err) {
      showError({ title: "Stop request failed", message: String(err) });
    }
  }

  async function clearTable() {
    try {
      await fetch("/api/clear", { method: "POST" });
      fetchPackets();
    } catch (err) {
      showError({ title: "Clear request failed", message: String(err) });
    }
  }

  async function exportCsv() {
    const params = new URLSearchParams({
      protocol: state.protocol,
      src_ip: state.srcIp,
      dst_ip: state.dstIp,
    });
    try {
      const res = await fetch(`/api/export?${params.toString()}`);
      if (!res.ok) {
        throw new Error(`Export failed with HTTP ${res.status}`);
      }
      const blob = await res.blob();
      const disposition = res.headers.get("Content-Disposition") || "";
      const match = disposition.match(/filename="([^"]+)"/);
      const filename = match ? match[1] : "captured_packets.csv";
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      showError({ title: "CSV export failed", message: String(err) });
    }
  }

  // Event listeners
  els.refreshIfacesBtn.addEventListener("click", loadInterfaces);
  els.startBtn.addEventListener("click", startCapture);
  els.stopBtn.addEventListener("click", stopCapture);
  els.clearBtn.addEventListener("click", clearTable);
  els.exportBtn.addEventListener("click", exportCsv);
  els.dismissErrorBtn.addEventListener("click", hideError);

  els.protoTabs.forEach((btn) => {
    btn.addEventListener("click", () => {
      els.protoTabs.forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.protocol = btn.dataset.protocol || "ALL";
      fetchPackets();
    });
  });

  els.srcIpInput.addEventListener("input", (e) => {
    state.srcIp = e.target.value.trim();
    fetchPackets();
  });

  els.dstIpInput.addEventListener("input", (e) => {
    state.dstIp = e.target.value.trim();
    fetchPackets();
  });

  els.resetFiltersBtn.addEventListener("click", () => {
    state.protocol = "ALL";
    state.srcIp = "";
    state.dstIp = "";
    els.srcIpInput.value = "";
    els.dstIpInput.value = "";
    els.protoTabs.forEach((b) => b.classList.toggle("active", b.dataset.protocol === "ALL"));
    fetchPackets();
  });

  // Initialize dashboard and poll real backend every 1 second
  loadInterfaces();
  fetchPackets();
  state.pollTimer = window.setInterval(fetchPackets, 1000);
})();
