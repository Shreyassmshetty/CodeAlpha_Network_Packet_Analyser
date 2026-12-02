import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import express, { type Request, type Response } from 'express';
import { createServer as createViteServer } from 'vite';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PROJECT_DIR = path.resolve(__dirname, 'network_packet_analyzer');
const BRIDGE_SCRIPT = path.resolve(PROJECT_DIR, 'bridge.py');

// Exact deliverable files included in the CodeAlpha internship project viewer & ZIP export.
const DELIVERABLE_FILES = [
  { path: 'README.md', language: 'markdown', summary: 'Complete documentation, setup, execution, and screenshot guide' },
  { path: 'requirements.txt', language: 'text', summary: 'Python dependencies (Flask, Scapy, Werkzeug)' },
  { path: 'app.py', language: 'python', summary: 'Flask web server and REST API routes' },
  { path: 'sniffer.py', language: 'python', summary: 'Scapy AsyncSniffer capture engine and header-only metadata parser' },
  { path: 'utils.py', language: 'python', summary: 'Privilege diagnostics, interface helpers, CSV sanitizer, and filters' },
  { path: 'templates/index.html', language: 'html', summary: 'Flask Jinja2 dark-mode cybersecurity dashboard markup' },
  { path: 'static/css/style.css', language: 'css', summary: 'Responsive dark-mode stylesheet with tabular telemetry layout' },
  { path: 'static/js/app.js', language: 'javascript', summary: 'Frontend API client, filtering, safe DOM rendering, and CSV download' },
] as const;

const ALLOWED_FILE_SET = new Set<string>(DELIVERABLE_FILES.map((f) => f.path));

interface PendingRequest {
  resolve: (value: Record<string, unknown>) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
}

class PythonCaptureBridge {
  private proc: ChildProcessWithoutNullStreams | null = null;
  private reqSeq = 0;
  private pending = new Map<number, PendingRequest>();

  private ensureProcess(): ChildProcessWithoutNullStreams {
    if (this.proc && !this.proc.killed && this.proc.exitCode === null) {
      return this.proc;
    }

    const child = spawn('python3', ['-u', BRIDGE_SCRIPT], {
      cwd: PROJECT_DIR,
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    this.proc = child;

    const rl = readline.createInterface({ input: child.stdout });
    rl.on('line', (line) => {
      try {
        const msg = JSON.parse(line) as Record<string, unknown>;
        const reqId = Number(msg.req_id);
        const entry = this.pending.get(reqId);
        if (entry) {
          clearTimeout(entry.timer);
          this.pending.delete(reqId);
          entry.resolve(msg);
        }
      } catch {
        // Ignore non-JSON lines on stdout
      }
    });

    child.stderr.on('data', (chunk: Buffer) => {
      const text = chunk.toString('utf8').trim();
      if (text) {
        console.error('[python-bridge stderr]', text);
      }
    });

    child.on('error', (err) => {
      for (const [id, entry] of this.pending.entries()) {
        clearTimeout(entry.timer);
        entry.reject(new Error(`Failed to start Python capture bridge: ${err.message}`));
        this.pending.delete(id);
      }
      if (this.proc === child) {
        this.proc = null;
      }
    });

    child.on('exit', () => {
      for (const [id, entry] of this.pending.entries()) {
        clearTimeout(entry.timer);
        entry.reject(new Error('Python capture bridge process exited unexpectedly.'));
        this.pending.delete(id);
      }
      if (this.proc === child) {
        this.proc = null;
      }
    });

    return child;
  }

  public request(payload: Record<string, unknown>, timeoutMs = 8000): Promise<Record<string, unknown>> {
    return new Promise((resolve, reject) => {
      let proc: ChildProcessWithoutNullStreams;
      try {
        proc = this.ensureProcess();
      } catch (err) {
        reject(err instanceof Error ? err : new Error(String(err)));
        return;
      }

      const reqId = ++this.reqSeq;
      const timer = setTimeout(() => {
        this.pending.delete(reqId);
        reject(new Error('Timed out waiting for Python capture engine response.'));
      }, timeoutMs);

      this.pending.set(reqId, { resolve, reject, timer });
      proc.stdin.write(`${JSON.stringify({ ...payload, req_id: reqId })}\n`);
    });
  }

  public shutdown(): void {
    if (this.proc && !this.proc.killed) {
      this.proc.kill('SIGTERM');
    }
  }
}

const bridge = new PythonCaptureBridge();
process.on('SIGINT', () => {
  bridge.shutdown();
  process.exit(0);
});
process.on('SIGTERM', () => {
  bridge.shutdown();
  process.exit(0);
});

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '64kb' }));

  app.get('/api/interfaces', async (_req: Request, res: Response) => {
    try {
      const data = await bridge.request({ action: 'interfaces' });
      res.json(data);
    } catch (err) {
      res.status(500).json({
        ok: false,
        error: {
          code: 'PYTHON_UNAVAILABLE',
          title: 'Python runtime unavailable',
          message: err instanceof Error ? err.message : String(err),
          remediation: 'Verify Python 3 is installed and accessible as `python3`.',
        },
      });
    }
  });

  app.get('/api/status', async (_req: Request, res: Response) => {
    try {
      const data = await bridge.request({ action: 'status' });
      res.json(data);
    } catch (err) {
      res.status(500).json({
        ok: false,
        error: {
          code: 'PYTHON_UNAVAILABLE',
          title: 'Python capture engine unavailable',
          message: err instanceof Error ? err.message : String(err),
        },
      });
    }
  });

  app.post('/api/capture/start', async (req: Request, res: Response) => {
    const iface = typeof req.body?.interface === 'string' ? req.body.interface.trim() : '';
    const engine = req.body?.engine === 'raw_socket' ? 'raw_socket' : 'scapy';

    if (!iface || iface.length > 64) {
      res.status(400).json({
        ok: false,
        error: {
          code: 'INVALID_INTERFACE',
          title: 'No network interface selected',
          message: 'Select a valid network interface before starting packet capture.',
          remediation: 'Choose an active interface from the dropdown and try again.',
        },
      });
      return;
    }

    try {
      const data = await bridge.request({
        action: 'start',
        interface: iface,
        engine,
      });
      res.status(data.ok ? 200 : 400).json(data);
    } catch (err) {
      res.status(500).json({
        ok: false,
        error: {
          code: 'START_FAILED',
          title: 'Failed to start capture',
          message: err instanceof Error ? err.message : String(err),
        },
      });
    }
  });

  app.post('/api/capture/stop', async (_req: Request, res: Response) => {
    try {
      const data = await bridge.request({ action: 'stop' });
      res.json(data);
    } catch (err) {
      res.status(500).json({
        ok: false,
        error: {
          code: 'STOP_FAILED',
          title: 'Failed to stop capture',
          message: err instanceof Error ? err.message : String(err),
        },
      });
    }
  });

  app.post('/api/capture/clear', async (_req: Request, res: Response) => {
    try {
      const data = await bridge.request({ action: 'clear' });
      res.json(data);
    } catch (err) {
      res.status(500).json({
        ok: false,
        error: {
          code: 'CLEAR_FAILED',
          title: 'Failed to clear captured packets',
          message: err instanceof Error ? err.message : String(err),
        },
      });
    }
  });

  app.get('/api/packets', async (req: Request, res: Response) => {
    const protocol = typeof req.query.protocol === 'string' ? req.query.protocol : 'ALL';
    const srcIp = typeof req.query.src_ip === 'string' ? req.query.src_ip : '';
    const dstIp = typeof req.query.dst_ip === 'string' ? req.query.dst_ip : '';
    const limitRaw = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 150;
    const limit = Number.isFinite(limitRaw) ? Math.max(1, Math.min(limitRaw, 500)) : 150;

    try {
      const data = await bridge.request({
        action: 'packets',
        protocol,
        src_ip: srcIp,
        dst_ip: dstIp,
        limit,
      });
      res.json(data);
    } catch (err) {
      res.status(500).json({
        ok: false,
        error: {
          code: 'FETCH_FAILED',
          title: 'Failed to fetch packets',
          message: err instanceof Error ? err.message : String(err),
        },
      });
    }
  });

  app.get('/api/export', async (req: Request, res: Response) => {
    const protocol = typeof req.query.protocol === 'string' ? req.query.protocol : 'ALL';
    const srcIp = typeof req.query.src_ip === 'string' ? req.query.src_ip : '';
    const dstIp = typeof req.query.dst_ip === 'string' ? req.query.dst_ip : '';

    try {
      const data = await bridge.request({
        action: 'export',
        protocol,
        src_ip: srcIp,
        dst_ip: dstIp,
      });
      const csvText = typeof data.csv === 'string' ? data.csv : '';
      const stamp = new Date().toISOString().replace(/[-:]/g, '').replace('T', '_').slice(0, 15);
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="captured_packets_${stamp}.csv"`);
      res.send(csvText);
    } catch (err) {
      res.status(500).json({
        ok: false,
        error: {
          code: 'EXPORT_FAILED',
          title: 'CSV export failed',
          message: err instanceof Error ? err.message : String(err),
        },
      });
    }
  });

  app.get('/api/project/files', (_req: Request, res: Response) => {
    const files = DELIVERABLE_FILES.map((item) => {
      const fullPath = path.resolve(PROJECT_DIR, item.path);
      const size = fs.existsSync(fullPath) ? fs.statSync(fullPath).size : 0;
      return {
        ...item,
        size,
      };
    });
    res.json({ ok: true, projectName: 'network_packet_analyzer', files });
  });

  app.get('/api/project/file', (req: Request, res: Response) => {
    const requested = typeof req.query.path === 'string' ? req.query.path.trim() : '';
    if (!ALLOWED_FILE_SET.has(requested)) {
      res.status(404).json({ ok: false, error: 'File not found in project deliverables.' });
      return;
    }

    const resolvedPath = path.resolve(PROJECT_DIR, requested);
    if (!resolvedPath.startsWith(PROJECT_DIR + path.sep)) {
      res.status(403).json({ ok: false, error: 'Access denied.' });
      return;
    }

    try {
      const content = fs.readFileSync(resolvedPath, 'utf8');
      const meta = DELIVERABLE_FILES.find((f) => f.path === requested);
      res.json({
        ok: true,
        path: requested,
        language: meta?.language ?? 'text',
        summary: meta?.summary ?? '',
        content,
      });
    } catch {
      res.status(500).json({ ok: false, error: 'Failed to read project file.' });
    }
  });

  app.get('/api/project/download', (_req: Request, res: Response) => {
    const pyScript = `
import io, os, sys, zipfile
base = sys.argv[1]
files = sys.argv[2:]
buf = io.BytesIO()
with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
    for rel in files:
        full = os.path.join(base, rel)
        if os.path.isfile(full):
            zf.write(full, arcname=os.path.join("network_packet_analyzer", rel))
sys.stdout.buffer.write(buf.getvalue())
`;
    const child = spawn(
      'python3',
      ['-c', pyScript, PROJECT_DIR, ...DELIVERABLE_FILES.map((f) => f.path)],
      { stdio: ['ignore', 'pipe', 'pipe'] },
    );

    const chunks: Buffer[] = [];
    let responded = false;
    child.stdout.on('data', (chunk: Buffer) => chunks.push(chunk));
    child.on('error', () => {
      if (responded) return;
      responded = true;
      res.status(500).json({ ok: false, error: 'Python runtime unavailable for ZIP export.' });
    });
    child.on('close', (code) => {
      if (responded) return;
      responded = true;
      if (code !== 0) {
        res.status(500).json({ ok: false, error: 'Could not package project ZIP archive.' });
        return;
      }
      const zipBuffer = Buffer.concat(chunks);
      res.setHeader('Content-Type', 'application/zip');
      res.setHeader('Content-Disposition', 'attachment; filename="network_packet_analyzer.zip"');
      res.setHeader('Content-Length', String(zipBuffer.length));
      res.send(zipBuffer);
    });
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const PORT = 3000;
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Network Packet Analyzer server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
