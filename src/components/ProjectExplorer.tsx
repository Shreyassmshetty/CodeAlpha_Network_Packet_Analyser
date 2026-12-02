import { useEffect, useState } from 'react';
import { Check, Copy, Download, FileCode2, FileText } from 'lucide-react';
import type { ProjectFileContent, ProjectFileMeta } from '../types';

export function ProjectExplorer() {
  const [files, setFiles] = useState<ProjectFileMeta[]>([]);
  const [selectedPath, setSelectedPath] = useState<string>('sniffer.py');
  const [fileContent, setFileContent] = useState<ProjectFileContent | null>(null);
  const [loadingList, setLoadingList] = useState(true);
  const [loadingFile, setLoadingFile] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let mounted = true;
    fetch('/api/project/files')
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json();
      })
      .then((data) => {
        if (!mounted) return;
        const list = Array.isArray(data.files) ? (data.files as ProjectFileMeta[]) : [];
        setFiles(list);
        if (list.length > 0 && !list.some((f) => f.path === 'sniffer.py')) {
          setSelectedPath(list[0].path);
        }
      })
      .catch((err) => {
        if (mounted) {
          setLoadError(err instanceof Error ? err.message : 'Unable to load project file list.');
        }
      })
      .finally(() => {
        if (mounted) setLoadingList(false);
      });
    return () => {
      mounted = false;
    };
  }, []);

  useEffect(() => {
    if (!selectedPath) return;
    let mounted = true;
    setLoadingFile(true);
    setLoadError(null);
    fetch(`/api/project/file?path=${encodeURIComponent(selectedPath)}`)
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json();
      })
      .then((data) => {
        if (!mounted) return;
        if (data.ok) {
          setFileContent(data as ProjectFileContent);
        } else {
          setLoadError(data.error ?? 'Failed to load file.');
        }
      })
      .catch((err) => {
        if (mounted) {
          setLoadError(err instanceof Error ? err.message : 'Unable to read source file.');
        }
      })
      .finally(() => {
        if (mounted) setLoadingFile(false);
      });
    return () => {
      mounted = false;
    };
  }, [selectedPath]);

  const handleCopy = async () => {
    if (!fileContent?.content) return;
    try {
      await navigator.clipboard.writeText(fileContent.content);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard API unavailable in some restricted frames
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 p-4 sm:p-5 rounded-lg bg-[#111827] border border-slate-800/90">
        <div className="space-y-1">
          <h2 className="text-base font-semibold text-slate-100">
            Complete CodeAlpha Python + Scapy + Flask Project
          </h2>
          <p className="text-xs text-slate-400">
            Inspect every deliverable file inside{' '}
            <span className="font-mono text-slate-300">network_packet_analyzer/</span> or download
            the ready-to-run ZIP archive for local execution.
          </p>
        </div>
        <a
          href="/api/project/download"
          download="network_packet_analyzer.zip"
          className="inline-flex items-center justify-center gap-2 h-10 px-4 rounded-md text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition-colors whitespace-nowrap shrink-0"
        >
          <Download className="w-4 h-4" aria-hidden="true" />
          <span>Download ZIP Archive</span>
        </a>
      </div>
      {loadError && (
        <div role="alert" className="px-4 py-3 rounded-lg bg-red-950/35 border border-red-500/40 text-xs text-red-200">
          {loadError}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
        {/* File List */}
        <div className="lg:col-span-4 rounded-lg bg-[#111827] border border-slate-800/90 overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800/90 flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-200 font-mono">
              network_packet_analyzer/
            </span>
            <span className="text-xs text-slate-500 font-mono tabular-nums">
              {files.length} files
            </span>
          </div>

          <div className="divide-y divide-slate-800/60">
            {loadingList ? (
              <div className="p-4 text-xs text-slate-400">Loading project files...</div>
            ) : (
              files.map((file) => {
                const isSelected = file.path === selectedPath;
                const Icon = file.language === 'markdown' || file.language === 'text' ? FileText : FileCode2;
                return (
                  <button
                    key={file.path}
                    type="button"
                    onClick={() => setSelectedPath(file.path)}
                    className={`w-full px-4 py-3 text-left flex items-start gap-3 transition-colors ${
                      isSelected
                        ? 'bg-slate-800/80 text-cyan-300'
                        : 'text-slate-300 hover:bg-slate-800/40'
                    }`}
                  >
                    <Icon className="w-4 h-4 mt-0.5 shrink-0" aria-hidden="true" />
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-mono font-medium truncate">{file.path}</span>
                        <span className="text-[11px] font-mono text-slate-500 tabular-nums shrink-0">
                          {(file.size / 1024).toFixed(1)} KB
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-500 mt-0.5 line-clamp-2">
                        {file.summary}
                      </p>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Code Viewer */}
        <div className="lg:col-span-8 rounded-lg bg-[#111827] border border-slate-800/90 overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800/90 flex items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="text-xs font-mono font-semibold text-slate-100 truncate">
                network_packet_analyzer/{selectedPath}
              </div>
              {fileContent?.summary && (
                <div className="text-[11px] text-slate-400 truncate mt-0.5">
                  {fileContent.summary}
                </div>
              )}
            </div>
            <button
              type="button"
              onClick={handleCopy}
              disabled={!fileContent}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors whitespace-nowrap shrink-0"
            >
              {copied ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Copy File</span>
                </>
              )}
            </button>
          </div>

          <div className="overflow-auto max-h-[620px] bg-[#0B0F17] p-4">
            {loadingFile ? (
              <div className="text-xs text-slate-400 font-mono">Loading source file...</div>
            ) : (
              <pre className="text-xs leading-relaxed font-mono text-slate-200 whitespace-pre">
                <code>{fileContent?.content ?? ''}</code>
              </pre>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
