export type ProtocolFilter = 'ALL' | 'TCP' | 'UDP' | 'ICMP' | 'DNS' | 'HTTP' | 'OTHER';

export type CaptureEngineMode = 'scapy' | 'raw_socket';

export type WorkspaceTab = 'analyzer' | 'source' | 'guide';

export interface NetworkInterface {
  name: string;
  description: string;
  ip?: string;
  is_loopback?: boolean;
}

export interface CaptureError {
  code?: string;
  title: string;
  message: string;
  remediation?: string;
}

export interface EnvironmentInfo {
  python_version: string;
  os: string;
  os_release: string;
  scapy_available: boolean;
  scapy_version: string | null;
  scapy_error: string | null;
  privileged: boolean;
  raw_socket_fallback_available: boolean;
  active_engine: CaptureEngineMode;
}

export interface PacketStats {
  total: number;
  tcp: number;
  udp: number;
  icmp: number;
  dns: number;
  http: number;
  other: number;
}

export interface PacketRecord {
  id: number;
  timestamp: string;
  source_ip: string;
  destination_ip: string;
  source_port: number | null;
  destination_port: number | null;
  protocol: string;
  length: number;
  ttl: number | null;
  ip_version: number | null;
  info: string;
}

export interface ProjectFileMeta {
  path: string;
  language: string;
  summary: string;
  size: number;
}

export interface ProjectFileContent extends ProjectFileMeta {
  content: string;
}
