# Network Packet Analyzer

**CodeAlpha Cyber Security Internship Project**

A Python-based live network packet sniffer and cybersecurity dashboard built with **Python**, **Scapy**, **Flask**, **HTML**, **CSS**, and **JavaScript**. It captures real network traffic from an authorized local network interface, analyzes header-level packet metadata in real time, supports filtering by protocol and IP address, and exports metadata to CSV.

---

## Ethical & Authorization Notice

> **Use only on networks and devices where you have explicit authorization.**
>
> Packet sniffing on unauthorized networks may violate organizational policies and applicable laws. By design, this tool extracts **header metadata only** (source/destination IP, ports, protocol, packet length, timestamp, TCP flags, DNS query name, and HTTP request/status line without query parameters, headers, cookies, or body content). It never stores or exposes raw payloads or credentials.

---

## Project Folder Structure

```text
network_packet_analyzer/
├── app.py                  # Flask server & REST API endpoints
├── sniffer.py              # Thread-safe Scapy packet capture & header parser
├── utils.py                # Privilege checks, interface discovery, CSV sanitizer, filters
├── requirements.txt        # Python package dependencies
├── README.md               # Project documentation, setup, and screenshot guide
├── templates/
│   └── index.html          # Dark-mode cybersecurity dashboard (Jinja2 template)
└── static/
    ├── css/
    │   └── style.css       # Responsive dark-mode styling
    └── js/
        └── app.js          # Frontend polling, filtering, controls, and CSV export
```

---

## How the Application Works

Web browsers **cannot directly capture raw network frames** due to browser sandboxing and OS security boundaries. This project uses a clean client-server architecture:

1. **Python / Scapy Capture Layer (`sniffer.py`)**:
   - Uses `scapy.all.AsyncSniffer` on a background thread bound to the user-selected local network interface.
   - Dissects Ethernet/IPv4/IPv6/ARP/TCP/UDP/ICMP/DNS/HTTP headers in memory and discards raw application payloads.
   - Maintains a thread-safe bounded ring buffer (`deque(maxlen=2000)`) and real-time protocol counters (`total`, `tcp`, `udp`, `icmp`, `dns`, `http`, `other`).
2. **Flask REST API Layer (`app.py`)**:
   - `GET /api/interfaces` — Lists available host network interfaces and privilege/Scapy diagnostics.
   - `GET /api/status` — Returns active capture status, statistics, and structured errors.
   - `POST /api/start` — Validates the selected interface and starts Scapy capture.
   - `POST /api/stop` — Stops the active Scapy sniffer cleanly.
   - `POST /api/clear` — Resets captured packets and counters.
   - `GET /api/packets` — Returns newest-first metadata filtered by `protocol`, `src_ip`, and `dst_ip`.
   - `GET /api/export` — Streams filtered packet metadata as a formula-safe RFC 4180 CSV file.
3. **Browser Dashboard Layer (`templates/index.html`, `static/css/style.css`, `static/js/app.js`)**:
   - Polls the local Flask server (`http://127.0.0.1:5000`) every second to update KPI cards and the live packet table using safe DOM `textContent` updates (preventing XSS).

---

## Prerequisites & Installation Instructions

### 1. System Requirements
- **Python 3.9+** (`python3 --version`)
- **Linux / macOS**: `libpcap` (typically pre-installed; on Debian/Ubuntu run `sudo apt install libpcap-dev`)
- **Windows**: Install **[Npcap](https://npcap.com/)** and enable *"Install Npcap in WinPcap API-compatible Mode"* during setup.

### 2. Clone / Extract Project & Create Virtual Environment

#### Linux / macOS
```bash
cd network_packet_analyzer
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

#### Windows (PowerShell)
```powershell
cd network_packet_analyzer
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -r requirements.txt
```

---

## Execution Instructions (Elevated Privileges Required)

Opening raw packet sockets requires administrator/root permissions on all desktop operating systems.

### Linux (Recommended: `sudo` with virtual environment Python)
```bash
sudo .venv/bin/python app.py
```
*Alternative (grant `CAP_NET_RAW` without running Flask as root):*
```bash
sudo setcap cap_net_raw,cap_net_admin=eip "$(readlink -f .venv/bin/python)"
.venv/bin/python app.py
```

### macOS
```bash
sudo .venv/bin/python app.py
```

### Windows
1. Open **PowerShell** or **Command Prompt** as **Administrator**.
2. Activate the virtual environment and run:
```powershell
.\.venv\Scripts\python.exe app.py
```

### Access the Dashboard
Open your browser and navigate to:
```text
http://127.0.0.1:5000
```

---

## Error Handling Verification

The application explicitly handles and reports:
- **Missing Scapy Installation**: Detects `ModuleNotFoundError` at import time and displays exact `pip install -r requirements.txt` remediation steps.
- **Missing Permissions**: Checks `geteuid() == 0` / `CAP_NET_RAW` (Linux/macOS) or `IsUserAnAdmin()` (Windows) and catches `PermissionError`, displaying platform-specific instructions.
- **Unavailable / Invalid Network Interface**: Validates requested interface names against live OS/Scapy interfaces and catches `OSError` if the interface is down or unsupported.

---

## Instructions for Capturing Submission Screenshots

For your **CodeAlpha Cyber Security Internship** report / GitHub repository, capture the following 5 screenshots while running locally:

1. **01_dashboard_idle.png** — Dashboard loaded at `http://127.0.0.1:5000` with the interface dropdown populated and authorization notice visible.
2. **02_live_capture.png** — Click **Start Capture** on your active Wi-Fi/Ethernet interface, open a website or run `ping 8.8.8.8` in a terminal, and capture the populated packet table with rising TCP/UDP/DNS/ICMP counters.
3. **03_protocol_and_ip_filter.png** — Select a protocol tab (e.g., `DNS` or `ICMP`) or enter a Source/Destination IP filter to demonstrate real-time filtering.
4. **04_csv_export.png** — Click **Export CSV** and screenshot the downloaded `captured_packets_*.csv` opened in VS Code or Excel showing clean header columns (`timestamp`, `source_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `length`, `info`).
5. **05_error_handling.png** — Optionally run `python3 app.py` *without* `sudo` and click **Start Capture** to demonstrate the meaningful permission-denied error banner in action.
