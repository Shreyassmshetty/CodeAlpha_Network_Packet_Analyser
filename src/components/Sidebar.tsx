import { Activity, BookOpen, Download, FolderCode, Shield, X } from 'lucide-react';
import type { EnvironmentInfo, WorkspaceTab } from '../types';

interface SidebarProps {
  activeTab: WorkspaceTab;
  onSelectTab: (tab: WorkspaceTab) => void;
  running: boolean;
  activeInterface: string | null;
  environment: EnvironmentInfo | null;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

const NAV_ITEMS: { id: WorkspaceTab; label: string; description: string; icon: typeof Activity }[] = [
  {
    id: 'analyzer',
    label: 'Live Analyzer',
    description: 'Real-time packet capture',
    icon: Activity,
  },
  {
    id: 'source',
    label: 'Project Source',
    description: 'Python, Scapy & Flask code',
    icon: FolderCode,
  },
  {
    id: 'guide',
    label: 'Setup & Guide',
    description: 'Install, run & screenshots',
    icon: BookOpen,
  },
];

export function Sidebar({
  activeTab,
  onSelectTab,
  running,
  activeInterface,
  environment,
  mobileOpen,
  onCloseMobile,
}: SidebarProps) {
  const sidebarBody = (
    <div className="flex h-full flex-col bg-[#0F1522] border-r border-slate-800/90">
      <div className="flex items-center justify-between px-5 h-16 border-b border-slate-800/90">
        <div className="flex items-center gap-2.5 min-w-0">
          <Shield className="w-5 h-5 text-cyan-400 shrink-0" aria-hidden="true" />
          <span className="text-sm font-semibold tracking-tight text-slate-100 whitespace-nowrap truncate">
            Packet Analyzer
          </span>
        </div>
        <button
          type="button"
          onClick={onCloseMobile}
          className="lg:hidden p-1.5 text-slate-400 hover:text-slate-100 rounded-md focus-visible:outline-2 focus-visible:outline-cyan-400"
          aria-label="Close navigation menu"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <nav className="flex-1 px-3 py-5 space-y-1" aria-label="Primary workspace navigation">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = activeTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                onSelectTab(item.id);
                onCloseMobile();
              }}
              className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-md text-left transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-cyan-400 ${
                isActive
                  ? 'bg-slate-800/80 text-cyan-300'
                  : 'text-slate-400 hover:bg-slate-800/40 hover:text-slate-100'
              }`}
            >
              <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
              <div className="min-w-0">
                <div className="text-sm font-medium whitespace-nowrap truncate">{item.label}</div>
                <div className="text-xs text-slate-500 whitespace-nowrap truncate">{item.description}</div>
              </div>
            </button>
          );
        })}
      </nav>

      <div className="px-4 py-4 border-t border-slate-800/90 space-y-3 text-xs">
        <div className="space-y-1.5">
          <div className="font-medium text-slate-300">Runtime Diagnostics</div>
          <div className="flex items-center justify-between text-slate-400">
            <span>Capture state</span>
            <span className={`font-mono font-medium ${running ? 'text-emerald-400' : 'text-slate-300'}`}>
              {running ? `Active (${activeInterface ?? ''})` : 'Idle'}
            </span>
          </div>
          <div className="flex items-center justify-between text-slate-400">
            <span>Python</span>
            <span className="font-mono text-slate-300">
              {environment ? environment.python_version : 'Checking...'}
            </span>
          </div>
          <div className="flex items-center justify-between text-slate-400">
            <span>Scapy</span>
            <span
              className={`font-mono ${
                environment?.scapy_available ? 'text-emerald-400' : 'text-amber-400'
              }`}
            >
              {environment
                ? environment.scapy_available
                  ? `v${environment.scapy_version}`
                  : 'Not installed'
                : 'Checking...'}
            </span>
          </div>
          <div className="flex items-center justify-between text-slate-400">
            <span>Privileges</span>
            <span
              className={`font-mono ${
                environment?.privileged ? 'text-emerald-400' : 'text-amber-400'
              }`}
            >
              {environment ? (environment.privileged ? 'Elevated' : 'Restricted') : 'Checking...'}
            </span>
          </div>
        </div>

        <a
          href="/api/project/download"
          download="network_packet_analyzer.zip"
          className="w-full inline-flex items-center justify-center gap-2 px-3 py-2 rounded-md text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 transition-colors whitespace-nowrap"
        >
          <Download className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Download Python Project</span>
        </a>

        <p className="text-[11px] leading-relaxed text-slate-500">
          CodeAlpha Cyber Security Internship · Header-only analysis · Authorized networks only
        </p>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block w-64 shrink-0 h-screen sticky top-0">{sidebarBody}</aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="w-64 h-full">{sidebarBody}</div>
          <button
            type="button"
            aria-label="Close overlay"
            className="flex-1 bg-black/60"
            onClick={onCloseMobile}
          />
        </div>
      )}
    </>
  );
}
