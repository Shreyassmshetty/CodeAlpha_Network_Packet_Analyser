import { useState } from 'react';
import { Check, Copy, Download } from 'lucide-react';

interface CodeBlockProps {
  title: string;
  code: string;
}

function CodeBlock({ title, code }: CodeBlockProps) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // Ignore clipboard failures
    }
  };

  return (
    <div className="rounded-lg bg-[#0B0F17] border border-slate-800 overflow-hidden">
      <div className="flex items-center justify-between px-3.5 py-2 border-b border-slate-800 bg-[#111827]">
        <span className="text-xs font-medium text-slate-300">{title}</span>
        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-slate-100 transition-colors"
        >
          {copied ? (
            <>
              <Check className="w-3.5 h-3.5 text-emerald-400" />
              <span>Copied</span>
            </>
          ) : (
            <>
              <Copy className="w-3.5 h-3.5" />
              <span>Copy</span>
            </>
          )}
        </button>
      </div>
      <pre className="p-3.5 text-xs font-mono text-slate-200 overflow-x-auto leading-relaxed">
        <code>{code}</code>
      </pre>
    </div>
  );
}

export function DocumentationView() {
  return (
    <div className="space-y-8 max-w-5xl">
      {/* Architecture & How It Works */}
      <section className="p-5 sm:p-6 rounded-lg bg-[#111827] border border-slate-800/90 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <h2 className="text-lg font-semibold text-slate-100">
            01. How the Application Works
          </h2>
          <a
            href="/api/project/download"
            download="network_packet_analyzer.zip"
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-md text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition-colors whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Download Project ZIP</span>
          </a>
        </div>

        <p className="text-sm text-slate-300 leading-relaxed">
          Web browsers operate inside a strict security sandbox and{' '}
          <strong className="text-slate-100">cannot directly capture raw network frames</strong>.
          Instead, this project separates raw packet capture from visualization across three cleanly
          isolated layers:
        </p>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-1">
          <div className="p-4 rounded-md bg-[#0B0F17] border border-slate-800 space-y-1.5">
            <div className="text-xs font-mono text-cyan-400">Layer 1 · sniffer.py</div>
            <h3 className="text-sm font-semibold text-slate-100">Python &amp; Scapy Engine</h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              Runs <code className="text-slate-200">scapy.all.AsyncSniffer</code> on a background
              thread bound to the selected local interface. Parses L2/L3/L4 headers and DNS/HTTP
              metadata into a thread-safe 2,000-packet ring buffer while discarding raw payloads.
            </p>
          </div>

          <div className="p-4 rounded-md bg-[#0B0F17] border border-slate-800 space-y-1.5">
            <div className="text-xs font-mono text-cyan-400">Layer 2 · app.py</div>
            <h3 className="text-sm font-semibold text-slate-100">Flask REST API</h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              Binds to <code className="text-slate-200">127.0.0.1:5000</code> and exposes endpoints
              for interface discovery, Start/Stop capture, real-time filtered metadata queries, and
              formula-safe RFC 4180 CSV export.
            </p>
          </div>

          <div className="p-4 rounded-md bg-[#0B0F17] border border-slate-800 space-y-1.5">
            <div className="text-xs font-mono text-cyan-400">Layer 3 · templates/ &amp; static/</div>
            <h3 className="text-sm font-semibold text-slate-100">Cybersecurity Dashboard</h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              Dark-mode HTML/CSS/JS frontend that polls the Flask backend every second, updates
              protocol counters and the live table using safe DOM{' '}
              <code className="text-slate-200">textContent</code> nodes, and handles error alerts.
            </p>
          </div>
        </div>
      </section>

      {/* Folder Structure */}
      <section className="p-5 sm:p-6 rounded-lg bg-[#111827] border border-slate-800/90 space-y-3">
        <h2 className="text-lg font-semibold text-slate-100">02. Project Folder Structure</h2>
        <CodeBlock
          title="Directory Layout"
          code={`network_packet_analyzer/
├── app.py                  # Flask server & REST API endpoints
├── sniffer.py              # Thread-safe Scapy packet capture & header parser
├── utils.py                # Privilege checks, interface discovery, CSV sanitizer, filters
├── requirements.txt        # Pinned Python dependencies (Flask, Scapy, Werkzeug)
├── README.md               # Full documentation & submission guide
├── templates/
│   └── index.html          # Dark-mode dashboard Jinja2 template
└── static/
    ├── css/
    │   └── style.css       # Responsive dark-mode CSS
    └── js/
        └── app.js          # Frontend polling, filtering, controls, CSV export`}
        />
      </section>

      {/* Installation Instructions */}
      <section className="p-5 sm:p-6 rounded-lg bg-[#111827] border border-slate-800/90 space-y-4">
        <h2 className="text-lg font-semibold text-slate-100">03. Local Installation Instructions</h2>
        <p className="text-sm text-slate-300 leading-relaxed">
          Requires Python 3.9+ and a packet capture driver: <code className="text-slate-100">libpcap</code>{' '}
          on Linux/macOS, or <strong className="text-slate-100">Npcap</strong> (with WinPcap
          API-compatible mode enabled) on Windows.
        </p>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <CodeBlock
            title="Linux & macOS Setup"
            code={`unzip network_packet_analyzer.zip
cd network_packet_analyzer
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt`}
          />
          <CodeBlock
            title="Windows Setup (PowerShell)"
            code={`# 1. Install Npcap from https://npcap.com/ (enable WinPcap compatibility)
# 2. Extract network_packet_analyzer.zip and open PowerShell:
cd network_packet_analyzer
python -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
pip install --upgrade pip
pip install -r requirements.txt`}
          />
        </div>
      </section>

      {/* Execution Instructions */}
      <section className="p-5 sm:p-6 rounded-lg bg-[#111827] border border-slate-800/90 space-y-4">
        <h2 className="text-lg font-semibold text-slate-100">
          04. Running Locally with Administrator / Root Privileges
        </h2>
        <p className="text-sm text-slate-300 leading-relaxed">
          Raw packet sockets are restricted by operating system kernels. Start the Flask server
          with elevated capture permissions, then open{' '}
          <code className="font-mono text-cyan-300">http://127.0.0.1:5000</code> in your browser.
        </p>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <CodeBlock
            title="Linux / macOS Execution"
            code={`# Option A: Run via sudo using the virtualenv interpreter
sudo .venv/bin/python app.py

# Option B (Linux only): Grant CAP_NET_RAW to avoid full root
sudo setcap cap_net_raw,cap_net_admin=eip "$(readlink -f .venv/bin/python)"
.venv/bin/python app.py`}
          />
          <CodeBlock
            title="Windows Execution (Administrator PowerShell)"
            code={`# Right-click PowerShell -> "Run as Administrator"
cd network_packet_analyzer
.\\.venv\\Scripts\\python.exe app.py

# Open browser at:
# http://127.0.0.1:5000`}
          />
        </div>
      </section>

      {/* Screenshot Capture Guide */}
      <section className="p-5 sm:p-6 rounded-lg bg-[#111827] border border-slate-800/90 space-y-4">
        <h2 className="text-lg font-semibold text-slate-100">
          05. Screenshot Guide for CodeAlpha Internship Submission
        </h2>
        <p className="text-sm text-slate-300 leading-relaxed">
          Capture the following five authentic screenshots on your local machine to include in your
          internship report and GitHub repository:
        </p>

        <ol className="space-y-3 text-sm text-slate-300">
          {[
            {
              name: '01_dashboard_idle.png',
              detail:
                'Open http://127.0.0.1:5000 after starting app.py with elevated privileges. Confirm the Network Interface selector is populated and the authorized-use banner is visible.',
            },
            {
              name: '02_live_packet_capture.png',
              detail:
                'Select your active Wi-Fi or Ethernet interface, click Start Capture, and generate normal authorized traffic (load a webpage or run `ping 8.8.8.8`). Capture the rising TCP/UDP/DNS/ICMP counters and live packet stream.',
            },
            {
              name: '03_filtered_traffic.png',
              detail:
                'Click a protocol filter button (such as DNS or ICMP) and enter a Source or Destination IP substring to prove real-time backend filtering.',
            },
            {
              name: '04_csv_metadata_export.png',
              detail:
                'Click Export CSV and open the downloaded `captured_packets_*.csv` file in VS Code or a spreadsheet app to show clean header-only columns.',
            },
            {
              name: '05_permission_error_handling.png',
              detail:
                'Run `python3 app.py` without sudo/Administrator rights and click Start Capture to document how the application catches and explains missing permissions.',
            },
          ].map((step, index) => (
            <li
              key={step.name}
              className="flex items-start gap-3 p-3.5 rounded-md bg-[#0B0F17] border border-slate-800"
            >
              <span className="font-mono text-xs text-cyan-400 pt-0.5 tabular-nums shrink-0">
                0{index + 1}.
              </span>
              <div className="space-y-1">
                <div className="font-mono text-xs font-semibold text-slate-100">{step.name}</div>
                <p className="text-xs text-slate-400 leading-relaxed">{step.detail}</p>
              </div>
            </li>
          ))}
        </ol>
      </section>
    </div>
  );
}
