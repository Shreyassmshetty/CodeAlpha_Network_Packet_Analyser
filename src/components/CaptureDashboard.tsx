import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Download,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  Square,
  Trash2,
  X,
} from 'lucide-react';
import type {
  CaptureEngineMode,
  CaptureError,
  EnvironmentInfo,
  NetworkInterface,
  PacketRecord,
  PacketStats,
  ProtocolFilter,
} from '../types';

interface CaptureDashboardProps {
  interfaces: NetworkInterface[];
  interfacesLoading: boolean;
  selectedInterface: string;
  onSelectInterface: (iface: string) => void;
  onRefreshInterfaces: () => void;
  engineMode: CaptureEngineMode;
  onChangeEngineMode: (mode: CaptureEngineMode) => void;
  running: boolean;
  activeInterface: string | null;
  onStartCapture: (overrideEngine?: CaptureEngineMode) => void;
  onStopCapture: () => void;
  onClearPackets: () => void;
  onExportCsv: () => void;
  packets: PacketRecord[];
  stats: PacketStats;
  environment: EnvironmentInfo | null;
  error: CaptureError | null;
  onDismissError: () => void;
  protocolFilter: ProtocolFilter;
  onChangeProtocolFilter: (proto: ProtocolFilter) => void;
  srcIpFilter: string;
  onChangeSrcIpFilter: (val: string) => void;
  dstIpFilter: string;
  onChangeDstIpFilter: (val: string) => void;
  onResetFilters: () => void;
  actionBusy: boolean;
}

const PROTOCOL_OPTIONS: { value: ProtocolFilter; label: string }[] = [
  { value: 'ALL', label: 'All' },
  { value: 'TCP', label: 'TCP' },
  { value: 'UDP', label: 'UDP' },
  { value: 'ICMP', label: 'ICMP' },
  { value: 'DNS', label: 'DNS' },
  { value: 'HTTP', label: 'HTTP' },
  { value: 'OTHER', label: 'Other' },
];

function getProtocolTextColor(protocol: string): string {
  switch (protocol.toUpperCase()) {
    case 'TCP':
      return 'text-sky-400';
    case 'UDP':
      return 'text-violet-400';
    case 'ICMP':
      return 'text-amber-400';
    case 'DNS':
      return 'text-emerald-400';
    case 'HTTP':
      return 'text-rose-400';
    default:
      return 'text-slate-400';
  }
}

export function CaptureDashboard({
  interfaces,
  interfacesLoading,
  selectedInterface,
  onSelectInterface,
  onRefreshInterfaces,
  engineMode,
  onChangeEngineMode,
  running,
  activeInterface,
  onStartCapture,
  onStopCapture,
  onClearPackets,
  onExportCsv,
  packets,
  stats,
  environment,
  error,
  onDismissError,
  protocolFilter,
  onChangeProtocolFilter,
  srcIpFilter,
  onChangeSrcIpFilter,
  dstIpFilter,
  onChangeDstIpFilter,
  onResetFilters,
  actionBusy,
}: CaptureDashboardProps) {
  const [selectedPacketId, setSelectedPacketId] = useState<number | null>(null);

  const selectedPacket = useMemo(
    () => packets.find((p) => p.id === selectedPacketId) ?? null,
    [packets, selectedPacketId],
  );

  const hasActiveFilters =
    protocolFilter !== 'ALL' || srcIpFilter.trim() !== '' || dstIpFilter.trim() !== '';

  const distribution = useMemo(() => {
    const total = stats.total || 0;
    const segments = [
      { key: 'TCP', count: stats.tcp, color: 'bg-sky-400' },
      { key: 'UDP', count: stats.udp, color: 'bg-violet-400' },
      { key: 'ICMP', count: stats.icmp, color: 'bg-amber-400' },
      { key: 'DNS', count: stats.dns, color: 'bg-emerald-400' },
      { key: 'HTTP', count: stats.http, color: 'bg-rose-400' },
      { key: 'Other', count: stats.other, color: 'bg-slate-500' },
    ];
    return segments.map((seg) => ({
      ...seg,
      pct: total > 0 ? Math.round((seg.count / total) * 1000) / 10 : 0,
    }));
  }, [stats]);

  const scapyMissingWithFallback =
    environment !== null &&
    !environment.scapy_available &&
    environment.raw_socket_fallback_available;

  return (
    <div className="space-y-6">
      {/* Ethical & Technical Boundary Notice */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-4 py-3 rounded-lg bg-[#111827] border border-slate-800/90 text-xs text-slate-400">
        <p className="leading-relaxed">
          <span className="font-semibold text-slate-200">Authorized Use &amp; Privacy Boundary:</span>{' '}
          Capture traffic only on networks and interfaces where you have explicit permission. Packet
          capture executes exclusively in the local Python backend—never in the browser—and records
          header metadata only (zero payload contents, cookies, or credentials).
        </p>
      </div>

      {/* Real Error Diagnostics Banner */}
      {error && (
        <div
          role="alert"
          className="px-4 py-4 rounded-lg bg-red-950/35 border border-red-500/40 text-red-100 space-y-2"
        >
          <div className="flex items-start justify-between gap-4">
            <div className="flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-red-400 shrink-0" aria-hidden="true" />
              <h2 className="text-sm font-semibold text-red-200">{error.title}</h2>
            </div>
            <button
              type="button"
              onClick={onDismissError}
              className="text-red-300 hover:text-red-100 p-1 rounded focus-visible:outline-2 focus-visible:outline-red-400"
              aria-label="Dismiss error message"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
          <p className="text-xs text-red-200/90 leading-relaxed">{error.message}</p>
          {error.remediation && (
            <p className="text-xs font-mono text-red-300 bg-red-950/60 px-3 py-2 rounded border border-red-500/25">
              {error.remediation}
            </p>
          )}
          {error.code === 'SCAPY_NOT_INSTALLED' && scapyMissingWithFallback && (
            <div className="pt-1 flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={() => {
                  onChangeEngineMode('raw_socket');
                  onStartCapture('raw_socket');
                }}
                className="px-3.5 py-2 rounded-md text-xs font-medium bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition-colors whitespace-nowrap"
              >
                Use Python AF_PACKET Fallback on Preview Host
              </button>
              <span className="text-xs text-red-200/80">
                Captures real live frames from this Linux container via Python stdlib (no simulated
                packets). Your downloadable local project uses Scapy exclusively.
              </span>
            </div>
          )}
        </div>
      )}

      {/* Preview Host Notice when Scapy is absent (shown before error if not dismissed) */}
      {!error && scapyMissingWithFallback && engineMode === 'scapy' && (
        <div className="px-4 py-3.5 rounded-lg bg-amber-950/25 border border-amber-500/35 text-xs text-amber-100 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="space-y-1">
            <div className="font-semibold text-amber-200">
              Scapy package is not installed in this preview container
            </div>
            <p className="text-amber-200/80 leading-relaxed">
              Clicking Start Capture in Scapy mode demonstrates real missing-dependency error
              handling. To inspect live traffic from this container&apos;s OS interfaces right now,
              switch the capture engine to <span className="font-mono text-amber-100">Python AF_PACKET</span>{' '}
              (real packets only, never simulated).
            </p>
          </div>
          <button
            type="button"
            onClick={() => onChangeEngineMode('raw_socket')}
            className="px-3.5 py-2 rounded-md text-xs font-medium bg-amber-500/20 hover:bg-amber-500/30 text-amber-200 border border-amber-500/40 transition-colors whitespace-nowrap shrink-0"
          >
            Switch to Python AF_PACKET
          </button>
        </div>
      )}

      {/* Capture Control Panel */}
      <section
        aria-label="Live capture controls"
        className="p-4 sm:p-5 rounded-lg bg-[#111827] border border-slate-800/90 flex flex-col xl:flex-row xl:items-end justify-between gap-4"
      >
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 flex-1">
          <div className="space-y-1.5">
            <label htmlFor="iface-select" className="block text-xs font-medium text-slate-300">
              Network Interface
            </label>
            <div className="flex items-center gap-2">
              <select
                id="iface-select"
                value={selectedInterface}
                disabled={running || interfacesLoading}
                onChange={(e) => onSelectInterface(e.target.value)}
                className="flex-1 min-w-0 h-10 px-3 rounded-md bg-[#0B0F17] border border-slate-700 text-sm text-slate-100 font-mono focus:border-cyan-400 focus:outline-none disabled:opacity-50"
              >
                {interfacesLoading && <option value="">Scanning OS interfaces...</option>}
                {!interfacesLoading && interfaces.length === 0 && (
                  <option value="">No network interfaces detected</option>
                )}
                {!interfacesLoading &&
                  interfaces.map((iface) => (
                    <option key={iface.name} value={iface.name}>
                      {iface.name} — {iface.description}
                    </option>
                  ))}
              </select>
              <button
                type="button"
                onClick={onRefreshInterfaces}
                disabled={running || interfacesLoading}
                title="Refresh network interfaces"
                aria-label="Refresh network interfaces"
                className="h-10 px-3 rounded-md bg-[#0B0F17] border border-slate-700 text-slate-300 hover:text-slate-100 hover:border-slate-500 transition-colors disabled:opacity-50 shrink-0"
              >
                <RefreshCw className={`w-4 h-4 ${interfacesLoading ? 'animate-spin' : ''}`} />
              </button>
            </div>
          </div>

          <div className="space-y-1.5">
            <span className="block text-xs font-medium text-slate-300">Python Capture Engine</span>
            <div className="flex items-center p-1 h-10 rounded-md bg-[#0B0F17] border border-slate-700">
              <button
                type="button"
                disabled={running}
                onClick={() => onChangeEngineMode('scapy')}
                className={`flex-1 h-full px-3 rounded text-xs font-medium transition-colors whitespace-nowrap truncate disabled:opacity-60 ${
                  engineMode === 'scapy'
                    ? 'bg-slate-800 text-cyan-300'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Scapy (sniffer.py)
              </button>
              <button
                type="button"
                disabled={running || !environment?.raw_socket_fallback_available}
                onClick={() => onChangeEngineMode('raw_socket')}
                className={`flex-1 h-full px-3 rounded text-xs font-medium transition-colors whitespace-nowrap truncate disabled:opacity-40 ${
                  engineMode === 'raw_socket'
                    ? 'bg-slate-800 text-cyan-300'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Python AF_PACKET
              </button>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={() => onStartCapture()}
            disabled={running || actionBusy || !selectedInterface}
            className="h-10 inline-flex items-center gap-2 px-4 rounded-md text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition-colors disabled:opacity-40 disabled:cursor-not-allowed whitespace-nowrap shrink-0"
          >
            <Play className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Start Capture</span>
          </button>

          <button
            type="button"
            onClick={onStopCapture}
            disabled={!running || actionBusy}
            className="h-10 inline-flex items-center gap-2 px-4 rounded-md text-xs font-semibold bg-red-600 hover:bg-red-500 text-white transition-colors disabled:opacity-40 disabled:cursor-not-allowed whitespace-nowrap shrink-0"
          >
            <Square className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Stop Capture</span>
          </button>

          <button
            type="button"
            onClick={onClearPackets}
            disabled={actionBusy}
            className="h-10 inline-flex items-center gap-2 px-3.5 rounded-md text-xs font-medium bg-transparent border border-slate-700 text-slate-300 hover:text-slate-100 hover:border-slate-500 transition-colors whitespace-nowrap shrink-0"
          >
            <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Clear</span>
          </button>

          <button
            type="button"
            onClick={onExportCsv}
            disabled={stats.total === 0}
            className="h-10 inline-flex items-center gap-2 px-3.5 rounded-md text-xs font-medium bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 transition-colors disabled:opacity-40 disabled:cursor-not-allowed whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Export CSV</span>
          </button>
        </div>
      </section>

      {/* KPI Summary Strip */}
      <section aria-label="Real-time packet metrics" className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-6 gap-3">
        {[
          { label: 'Total Packets', value: stats.total, color: 'text-slate-100' },
          { label: 'TCP', value: stats.tcp, color: 'text-sky-400' },
          { label: 'UDP', value: stats.udp, color: 'text-violet-400' },
          { label: 'ICMP', value: stats.icmp, color: 'text-amber-400' },
          { label: 'DNS / HTTP', value: stats.dns + stats.http, color: 'text-emerald-400' },
          { label: 'Other', value: stats.other, color: 'text-slate-400' },
        ].map((metric) => (
          <div
            key={metric.label}
            className="px-4 py-3.5 rounded-lg bg-[#111827] border border-slate-800/90 space-y-1"
          >
            <div className="text-xs text-slate-400">{metric.label}</div>
            <div className={`text-2xl font-semibold font-mono tabular-nums ${metric.color}`}>
              {metric.value.toLocaleString()}
            </div>
          </div>
        ))}
      </section>

      {/* Protocol Share Bar */}
      <section
        aria-label="Protocol distribution"
        className="px-4 py-3.5 rounded-lg bg-[#111827] border border-slate-800/90 space-y-2.5"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <span className="font-medium text-slate-200">Protocol Distribution</span>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-slate-400 font-mono tabular-nums">
            {distribution.map((seg) => (
              <span key={seg.key}>
                {seg.key} {seg.pct.toFixed(1)}%
              </span>
            ))}
          </div>
        </div>
        <div className="h-2 w-full rounded-full bg-slate-900 overflow-hidden flex">
          {stats.total === 0 ? (
            <div className="h-full w-full bg-slate-800/70" />
          ) : (
            distribution.map((seg) =>
              seg.count > 0 ? (
                <div
                  key={seg.key}
                  style={{ width: `${(seg.count / stats.total) * 100}%` }}
                  className={`h-full ${seg.color} transition-all duration-200`}
                  title={`${seg.key}: ${seg.count} packets (${seg.pct}%)`}
                />
              ) : null,
            )
          )}
        </div>
      </section>

      {/* Filter Toolbar */}
      <section
        aria-label="Packet filtering controls"
        className="flex flex-col lg:flex-row lg:items-center justify-between gap-3"
      >
        <div
          role="group"
          aria-label="Filter by protocol"
          className="inline-flex items-center flex-wrap gap-1 p-1 rounded-lg bg-[#111827] border border-slate-800/90"
        >
          {PROTOCOL_OPTIONS.map((opt) => {
            const active = protocolFilter === opt.value;
            return (
              <button
                key={opt.value}
                type="button"
                onClick={() => onChangeProtocolFilter(opt.value)}
                className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  active
                    ? 'bg-slate-800 text-cyan-300'
                    : 'text-slate-400 hover:text-slate-100'
                }`}
              >
                {opt.label}
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2.5 flex-1 lg:justify-end">
          <div className="relative flex-1 sm:flex-none sm:w-52">
            <Search
              className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <input
              type="text"
              value={srcIpFilter}
              onChange={(e) => onChangeSrcIpFilter(e.target.value)}
              placeholder="Source IP (e.g. 127.0.0.1)"
              aria-label="Filter by source IP address"
              className="w-full h-9 pl-8 pr-3 rounded-md bg-[#111827] border border-slate-800 text-xs font-mono text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
            />
          </div>

          <div className="relative flex-1 sm:flex-none sm:w-52">
            <Search
              className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <input
              type="text"
              value={dstIpFilter}
              onChange={(e) => onChangeDstIpFilter(e.target.value)}
              placeholder="Dest IP (e.g. 10.0.0.1)"
              aria-label="Filter by destination IP address"
              className="w-full h-9 pl-8 pr-3 rounded-md bg-[#111827] border border-slate-800 text-xs font-mono text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
            />
          </div>

          {hasActiveFilters && (
            <button
              type="button"
              onClick={onResetFilters}
              className="h-9 inline-flex items-center gap-1.5 px-3 rounded-md text-xs font-medium text-slate-300 hover:text-slate-100 border border-slate-700 hover:border-slate-500 transition-colors whitespace-nowrap shrink-0"
            >
              <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Reset</span>
            </button>
          )}
        </div>
      </section>

      {/* Live Packet Table & Header Metadata Inspector */}
      <section className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        <div
          className={`${
            selectedPacket ? 'xl:col-span-8' : 'xl:col-span-12'
          } rounded-lg bg-[#111827] border border-slate-800/90 overflow-hidden`}
        >
          <div className="flex items-center justify-between gap-4 px-4 py-3 border-b border-slate-800/90">
            <div className="flex items-center gap-3">
              <h2 className="text-sm font-semibold text-slate-100">Captured Packet Stream</h2>
              {running && (
                <span className="inline-flex items-center gap-1.5 text-xs text-emerald-400 font-medium">
                  <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                  <span>Live on {activeInterface}</span>
                </span>
              )}
            </div>
            <div className="text-xs font-mono text-slate-400 tabular-nums whitespace-nowrap">
              {packets.length} displayed · {stats.total.toLocaleString()} total
            </div>
          </div>

          <div className="overflow-x-auto max-h-[520px]">
            <table className="w-full border-collapse text-left text-xs">
              <thead className="sticky top-0 z-10 bg-[#161F30] text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2.5 px-3 font-medium whitespace-nowrap">#</th>
                  <th className="py-2.5 px-3 font-medium whitespace-nowrap">Timestamp (UTC)</th>
                  <th className="py-2.5 px-3 font-medium whitespace-nowrap">Protocol</th>
                  <th className="py-2.5 px-3 font-medium whitespace-nowrap">Source IP</th>
                  <th className="py-2.5 px-3 font-medium whitespace-nowrap">Src Port</th>
                  <th className="py-2.5 px-3 font-medium whitespace-nowrap">Destination IP</th>
                  <th className="py-2.5 px-3 font-medium whitespace-nowrap">Dst Port</th>
                  <th className="py-2.5 px-3 font-medium text-right whitespace-nowrap">Size (B)</th>
                  <th className="py-2.5 px-3 font-medium whitespace-nowrap">Summary</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {packets.length === 0 ? (
                  <tr>
                    <td colSpan={9} className="py-14 px-6 text-center text-slate-400">
                      {running ? (
                        <div className="space-y-1">
                          <div className="text-sm font-medium text-slate-200">
                            Listening on {activeInterface}...
                          </div>
                          <div className="text-xs text-slate-400">
                            {hasActiveFilters
                              ? 'No captured packets match your current protocol or IP filters.'
                              : 'Waiting for real network traffic on the selected interface.'}
                          </div>
                        </div>
                      ) : (
                        <div className="space-y-1.5">
                          <div className="text-sm font-medium text-slate-200">
                            No packets captured yet
                          </div>
                          <div className="text-xs text-slate-400 max-w-md mx-auto">
                            Select an authorized interface above and click Start Capture to inspect
                            real live network headers captured by Python.
                          </div>
                        </div>
                      )}
                    </td>
                  </tr>
                ) : (
                  packets.map((pkt) => {
                    const isSelected = pkt.id === selectedPacketId;
                    return (
                      <tr
                        key={pkt.id}
                        onClick={() => setSelectedPacketId(isSelected ? null : pkt.id)}
                        className={`h-10 cursor-pointer transition-colors ${
                          isSelected
                            ? 'bg-cyan-500/12 text-slate-100'
                            : 'hover:bg-slate-800/50 text-slate-200'
                        }`}
                      >
                        <td className="px-3 font-mono text-slate-500 tabular-nums whitespace-nowrap">
                          {pkt.id}
                        </td>
                        <td className="px-3 font-mono text-slate-300 tabular-nums whitespace-nowrap">
                          {pkt.timestamp}
                        </td>
                        <td
                          className={`px-3 font-mono font-semibold whitespace-nowrap ${getProtocolTextColor(
                            pkt.protocol,
                          )}`}
                        >
                          {pkt.protocol}
                        </td>
                        <td className="px-3 font-mono text-slate-200 whitespace-nowrap">
                          {pkt.source_ip}
                        </td>
                        <td className="px-3 font-mono text-slate-400 tabular-nums whitespace-nowrap">
                          {pkt.source_port ?? '—'}
                        </td>
                        <td className="px-3 font-mono text-slate-200 whitespace-nowrap">
                          {pkt.destination_ip}
                        </td>
                        <td className="px-3 font-mono text-slate-400 tabular-nums whitespace-nowrap">
                          {pkt.destination_port ?? '—'}
                        </td>
                        <td className="px-3 font-mono text-slate-200 text-right tabular-nums whitespace-nowrap">
                          {pkt.length}
                        </td>
                        <td
                          className="px-3 text-slate-400 max-w-[260px] truncate"
                          title={pkt.info}
                        >
                          {pkt.info}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Packet Header Metadata Inspector (Zero Payload) */}
        {selectedPacket && (
          <aside
            aria-label="Selected packet header metadata"
            className="xl:col-span-4 rounded-lg bg-[#111827] border border-slate-800/90 p-4 space-y-4"
          >
            <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-800/90">
              <div>
                <h3 className="text-sm font-semibold text-slate-100">
                  Packet #{selectedPacket.id} Metadata
                </h3>
                <div className="text-xs font-mono text-slate-400">{selectedPacket.timestamp} UTC</div>
              </div>
              <button
                type="button"
                onClick={() => setSelectedPacketId(null)}
                className="p-1.5 text-slate-400 hover:text-slate-100 rounded"
                aria-label="Close packet inspector"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <dl className="grid grid-cols-2 gap-x-4 gap-y-3 text-xs">
              <div>
                <dt className="text-slate-500">Protocol</dt>
                <dd className={`font-mono font-semibold mt-0.5 ${getProtocolTextColor(selectedPacket.protocol)}`}>
                  {selectedPacket.protocol}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Frame Size</dt>
                <dd className="font-mono text-slate-200 mt-0.5 tabular-nums">
                  {selectedPacket.length} bytes
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Source IP</dt>
                <dd className="font-mono text-slate-200 mt-0.5 break-all">{selectedPacket.source_ip}</dd>
              </div>
              <div>
                <dt className="text-slate-500">Source Port</dt>
                <dd className="font-mono text-slate-200 mt-0.5 tabular-nums">
                  {selectedPacket.source_port ?? 'N/A'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Destination IP</dt>
                <dd className="font-mono text-slate-200 mt-0.5 break-all">
                  {selectedPacket.destination_ip}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Destination Port</dt>
                <dd className="font-mono text-slate-200 mt-0.5 tabular-nums">
                  {selectedPacket.destination_port ?? 'N/A'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">IP Version</dt>
                <dd className="font-mono text-slate-200 mt-0.5">
                  {selectedPacket.ip_version ? `IPv${selectedPacket.ip_version}` : 'Link-Layer'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">TTL / Hop Limit</dt>
                <dd className="font-mono text-slate-200 mt-0.5 tabular-nums">
                  {selectedPacket.ttl ?? 'N/A'}
                </dd>
              </div>
            </dl>

            <div className="pt-3 border-t border-slate-800/90 space-y-1.5">
              <div className="text-xs text-slate-500">Header Analysis Summary</div>
              <div className="p-2.5 rounded bg-[#0B0F17] border border-slate-800 font-mono text-xs text-slate-200 break-words">
                {selectedPacket.info}
              </div>
            </div>

            <p className="text-[11px] leading-relaxed text-slate-500 pt-1">
              Payload privacy enforced: application bodies, cookies, and authentication headers are
              discarded at capture time in Python and never transmitted to the UI.
            </p>
          </aside>
        )}
      </section>
    </div>
  );
}
