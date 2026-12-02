import { useCallback, useEffect, useState } from 'react';
import { Download, Menu } from 'lucide-react';
import { CaptureDashboard } from './components/CaptureDashboard';
import { DocumentationView } from './components/DocumentationView';
import { ProjectExplorer } from './components/ProjectExplorer';
import { Sidebar } from './components/Sidebar';
import type {
  CaptureEngineMode,
  CaptureError,
  EnvironmentInfo,
  NetworkInterface,
  PacketRecord,
  PacketStats,
  ProtocolFilter,
  WorkspaceTab,
} from './types';

const EMPTY_STATS: PacketStats = {
  total: 0,
  tcp: 0,
  udp: 0,
  icmp: 0,
  dns: 0,
  http: 0,
  other: 0,
};

const TAB_TITLES: Record<WorkspaceTab, string> = {
  analyzer: 'Live Packet Analyzer',
  source: 'Project Source Files',
  guide: 'Installation & Execution Guide',
};

export default function App() {
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('analyzer');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [interfaces, setInterfaces] = useState<NetworkInterface[]>([]);
  const [interfacesLoading, setInterfacesLoading] = useState(true);
  const [selectedInterface, setSelectedInterface] = useState<string>('');
  const [engineMode, setEngineMode] = useState<CaptureEngineMode>('scapy');

  const [running, setRunning] = useState(false);
  const [activeInterface, setActiveInterface] = useState<string | null>(null);
  const [packets, setPackets] = useState<PacketRecord[]>([]);
  const [stats, setStats] = useState<PacketStats>(EMPTY_STATS);
  const [environment, setEnvironment] = useState<EnvironmentInfo | null>(null);
  const [error, setError] = useState<CaptureError | null>(null);
  const [actionBusy, setActionBusy] = useState(false);

  const [protocolFilter, setProtocolFilter] = useState<ProtocolFilter>('ALL');
  const [srcIpFilter, setSrcIpFilter] = useState('');
  const [dstIpFilter, setDstIpFilter] = useState('');

  const loadInterfaces = useCallback(async () => {
    setInterfacesLoading(true);
    try {
      const res = await fetch('/api/interfaces');
      const data = await res.json();
      if (!res.ok || !data.ok) {
        setError(
          data.error ?? {
            title: 'Failed to list network interfaces',
            message: 'The capture backend returned an unexpected error.',
          },
        );
        return;
      }
      if (data.environment) {
        const env = data.environment as EnvironmentInfo;
        setEnvironment(env);
        // Automatically select the working Python engine available on this host so Start Capture works immediately.
        if (!env.scapy_available && env.raw_socket_fallback_available) {
          setEngineMode('raw_socket');
        } else if (env.scapy_available) {
          setEngineMode('scapy');
        }
      }
      const list = Array.isArray(data.interfaces) ? (data.interfaces as NetworkInterface[]) : [];
      setInterfaces(list);
      setSelectedInterface((prev) => {
        if (prev && list.some((i) => i.name === prev)) return prev;
        // Prefer primary Ethernet/Wi-Fi interfaces (eth0/eth2/en0/wlan0), then loopback, then first available.
        const preferred =
          list.find((i) => /^(eth0|eth2|en0|wlan0|wlp)/.test(i.name)) ??
          list.find((i) => i.is_loopback) ??
          list[0];
        return preferred?.name ?? '';
      });
    } catch (err) {
      setError({
        title: 'Backend connection error',
        message: err instanceof Error ? err.message : 'Unable to reach Python capture bridge.',
        remediation: 'Verify the server is running on port 3000.',
      });
    } finally {
      setInterfacesLoading(false);
    }
  }, []);

  const fetchPackets = useCallback(async () => {
    const params = new URLSearchParams({
      protocol: protocolFilter,
      src_ip: srcIpFilter.trim(),
      dst_ip: dstIpFilter.trim(),
      limit: '150',
    });

    try {
      const res = await fetch(`/api/packets?${params.toString()}`);
      const data = await res.json();
      if (!data.ok) return;

      setRunning(Boolean(data.running));
      setActiveInterface(data.interface ?? null);
      setPackets(Array.isArray(data.packets) ? (data.packets as PacketRecord[]) : []);
      if (data.stats) {
        setStats(data.stats as PacketStats);
      }
      if (data.environment) {
        setEnvironment(data.environment as EnvironmentInfo);
      }
    } catch {
      // Transient polling errors are retried on the next tick
    }
  }, [protocolFilter, srcIpFilter, dstIpFilter]);

  useEffect(() => {
    loadInterfaces();
  }, [loadInterfaces]);

  useEffect(() => {
    fetchPackets();
    const timer = window.setInterval(fetchPackets, 1000);
    return () => window.clearInterval(timer);
  }, [fetchPackets]);

  const handleStartCapture = async (overrideEngine?: CaptureEngineMode) => {
    const modeToUse = overrideEngine ?? engineMode;
    setError(null);
    setActionBusy(true);
    try {
      const res = await fetch('/api/capture/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          interface: selectedInterface,
          engine: modeToUse,
        }),
      });
      const data = await res.json();
      if (data.environment) {
        setEnvironment(data.environment as EnvironmentInfo);
      }
      if (!res.ok || !data.ok) {
        setError(
          data.error ?? {
            title: 'Capture failed to start',
            message: data.message ?? 'Unknown capture error.',
          },
        );
        return;
      }
      setRunning(true);
      setActiveInterface(selectedInterface);
      await fetchPackets();
    } catch (err) {
      setError({
        title: 'Failed to start capture',
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setActionBusy(false);
    }
  };

  const handleStopCapture = async () => {
    setActionBusy(true);
    try {
      await fetch('/api/capture/stop', { method: 'POST' });
      setRunning(false);
      setActiveInterface(null);
      await fetchPackets();
    } catch (err) {
      setError({
        title: 'Failed to stop capture',
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setActionBusy(false);
    }
  };

  const handleClearPackets = async () => {
    setActionBusy(true);
    try {
      const res = await fetch('/api/capture/clear', { method: 'POST' });
      if (!res.ok) {
        setError({
          title: 'Failed to clear packets',
          message: `Clear request returned HTTP ${res.status}.`,
        });
        return;
      }
      setPackets([]);
      setStats(EMPTY_STATS);
    } catch (err) {
      setError({
        title: 'Failed to clear packets',
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setActionBusy(false);
    }
  };

  const handleExportCsv = async () => {
    const params = new URLSearchParams({
      protocol: protocolFilter,
      src_ip: srcIpFilter.trim(),
      dst_ip: dstIpFilter.trim(),
    });
    try {
      const res = await fetch(`/api/export?${params.toString()}`);
      if (!res.ok) {
        throw new Error(`CSV export returned HTTP ${res.status}`);
      }
      const blob = await res.blob();
      const disposition = res.headers.get('Content-Disposition') ?? '';
      const match = disposition.match(/filename="([^"]+)"/);
      const filename = match ? match[1] : 'captured_packets.csv';
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      setError({
        title: 'CSV export failed',
        message: err instanceof Error ? err.message : String(err),
      });
    }
  };

  const handleResetFilters = () => {
    setProtocolFilter('ALL');
    setSrcIpFilter('');
    setDstIpFilter('');
  };

  return (
    <div className="min-h-screen flex bg-[#0B0F17] text-slate-100">
      <Sidebar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        running={running}
        activeInterface={activeInterface}
        environment={environment}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar Contract: Breadcrumb trail left — single primary CTA right */}
        <header className="sticky top-0 z-30 h-16 px-4 sm:px-6 lg:px-8 bg-[#0B0F17]/95 backdrop-blur border-b border-slate-800/90 flex items-center justify-between gap-6">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-2 -ml-2 text-slate-400 hover:text-slate-100 rounded-md focus-visible:outline-2 focus-visible:outline-cyan-400"
              aria-label="Open navigation menu"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-500 hidden sm:inline whitespace-nowrap">
                CodeAlpha Cyber Security
              </span>
              <span className="text-slate-600 hidden sm:inline" aria-hidden="true">
                /
              </span>
              <h1 className="font-semibold text-slate-100 truncate">{TAB_TITLES[activeTab]}</h1>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <a
              href="/api/project/download"
              download="network_packet_analyzer.zip"
              className="inline-flex items-center gap-2 px-3.5 py-2 rounded-md text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Download Project ZIP</span>
            </a>
          </div>
        </header>

        <main className="flex-1 px-4 sm:px-6 lg:px-8 py-6 max-w-[1440px] w-full mx-auto">
          {activeTab === 'analyzer' && (
            <CaptureDashboard
              interfaces={interfaces}
              interfacesLoading={interfacesLoading}
              selectedInterface={selectedInterface}
              onSelectInterface={setSelectedInterface}
              onRefreshInterfaces={loadInterfaces}
              engineMode={engineMode}
              onChangeEngineMode={setEngineMode}
              running={running}
              activeInterface={activeInterface}
              onStartCapture={handleStartCapture}
              onStopCapture={handleStopCapture}
              onClearPackets={handleClearPackets}
              onExportCsv={handleExportCsv}
              packets={packets}
              stats={stats}
              environment={environment}
              error={error}
              onDismissError={() => setError(null)}
              protocolFilter={protocolFilter}
              onChangeProtocolFilter={setProtocolFilter}
              srcIpFilter={srcIpFilter}
              onChangeSrcIpFilter={setSrcIpFilter}
              dstIpFilter={dstIpFilter}
              onChangeDstIpFilter={setDstIpFilter}
              onResetFilters={handleResetFilters}
              actionBusy={actionBusy}
            />
          )}

          {activeTab === 'source' && <ProjectExplorer />}

          {activeTab === 'guide' && <DocumentationView />}
        </main>
      </div>
    </div>
  );
}
