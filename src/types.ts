export type InputKind = 'repo' | 'url' | 'script' | 'command';

export interface ResolvedInput {
  raw: string;
  kind: InputKind;
  label: string;
  fetch: {
    mode: 'git' | 'http' | 'paste' | 'command';
    url?: string;
    branch?: string;
    content?: string;
    path?: string;
  };
}

export interface CommandResult {
  commandId?: string;
  exitCode: number;
  durationMs?: number;
  stdout: string;
  stderr: string;
}

export interface SandboxInfo {
  id: string;
  provider?: string;
  ratePerHour?: number;
  ratePerSecond?: number;
  estimatedCostUsd?: number;
  timeoutMs?: number;
  raw?: unknown;
}

export interface LlmConfig {
  provider?: string;
  baseUrl: string;
  model: string;
  apiKey?: string;
}

export interface ToolCall {
  id: string;
  name: string;
  arguments: string;
}

export interface LlmMessage {
  role: 'system' | 'user' | 'assistant' | 'tool';
  content: string | null;
  tool_calls?: Array<{
    id: string;
    type: 'function';
    function: { name: string; arguments: string };
  }>;
  tool_call_id?: string;
}

// ----- evidence (mirrors sandbox/evidence.py) -----

export interface EvidenceRun {
  n: number;
  command: string;
  timeout_s?: number;
  exit_code: number;
  start?: number;
  end?: number;
  stdout?: string;
  stderr?: string;
}

export interface SensitiveRead {
  path: string;
  reason: string;
  flags?: string;
  success?: boolean;
  run?: number;
}

export interface FileWrite {
  path: string;
  op: string;
  flags?: string;
  success?: boolean;
  run?: number;
}

export interface ConnectEvent {
  ip: string;
  port: number;
  success?: boolean;
  run?: number;
}

export interface ExecEvent {
  path: string;
  argv: string;
  run?: number;
}

export interface Endpoint {
  ip: string;
  port: number;
  proto: string;
  outbound_bytes: number;
  inbound_bytes: number;
  packets: number;
  private: boolean;
  hosts: string[];
}

export interface HttpRecord {
  method: string;
  host: string;
  path: string;
  dst_ip: string;
  dst_port: number;
  content_length?: number;
  body_bytes?: number;
  content_type?: string;
  user_agent?: string;
  body_preview?: string;
}

export interface UploadRecord {
  method: string;
  host: string;
  path: string;
  dst_ip: string;
  dst_port: number;
  bytes: number;
  snippet: string;
  hosts?: string[];
}

export interface CanaryHit {
  token: string;
  dst_ip: string;
  dst_port: number;
  proto: string;
  snippet: string;
  hosts?: string[];
}

export interface Evidence {
  generated_at?: number;
  runs: EvidenceRun[];
  sensitive_reads: SensitiveRead[];
  file_writes: FileWrite[];
  connects: ConnectEvent[];
  execs: ExecEvent[];
  http: HttpRecord[];
  uploads: UploadRecord[];
  canary_hits: CanaryHit[];
  tls_sni: string[];
  dns_queries: string[];
  dns_map: Record<string, string[]>;
  endpoints: Endpoint[];
  workspace_new: string[];
  workspace_modified: string[];
  system_new: string[];
  system_modified: string[];
  deleted_files: string[];
}

// ----- static scan (mirrors sandbox/static_scan.py) -----

export interface StaticPattern {
  id: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  category: string;
  description: string;
  matches: Array<{ file: string; line: number; text: string }>;
}

export interface StaticScan {
  artifact_dir?: string;
  total_files: number;
  total_bytes: number;
  files: Array<{ path: string; size: number; kind: string; lines: number }>;
  previews: Record<string, string>;
  readme: string;
  patterns: StaticPattern[];
  urls: Array<{ url: string; file: string }>;
  ip_addresses?: Array<{ ip: string; file: string; line: number }>;
  domains: string[];
  primary_kind: string;
  suggested_steps: string[];
  single_file: string | null;
}

// ----- report -----

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type Verdict = 'clean' | 'suspicious' | 'dangerous' | 'inconclusive';

export interface Indicator {
  id: string;
  severity: Severity;
  category: string;
  title: string;
  description: string;
  evidence: string[];
  weight: number;
}

export interface AgentTranscriptStep {
  index: number;
  at: string;
  kind: 'note' | 'tool_call' | 'tool_result' | 'error';
  tool?: string;
  title: string;
  detail?: string;
  output?: string;
}

export interface HarnessReport {
  id: string;
  status: 'off' | 'ran' | 'failed' | 'unavailable';
  version?: string;
  model?: string;
  endpoint?: string;
  runNo?: number;
  exitCode?: number;
  mission?: string;
  transcript?: string;
  commands?: Array<{ path: string; argv: string }>;
  note?: string;
  error?: string;
}

export interface ScanReport {
  id: string;
  createdAt: string;
  input: { raw: string; kind: InputKind; label: string };
  status: 'done' | 'error';
  error?: string;
  verdict: Verdict;
  verdictLabel: string;
  score: number;
  headline: string;
  summary: string;
  indicators: Indicator[];
  network: {
    endpoints: Endpoint[];
    dnsQueries: string[];
    uploads: UploadRecord[];
    canaryLeaks: CanaryHit[];
    http: HttpRecord[];
  };
  files: {
    sensitiveReads: SensitiveRead[];
    workspaceNew: string[];
    workspaceModified: string[];
    systemNew: string[];
    systemModified: string[];
    deleted: string[];
    fileWrites?: FileWrite[];
  };
  processes: {
    execs: Array<{ path: string; argv: string; run?: number }>;
    runs: EvidenceRun[];
  };
  static: StaticScan;
  /** Coding-agent harness run inside the sandbox (optional, experimental). */
  harness?: HarnessReport;
  agent: {
    mode: 'llm' | 'deterministic' | 'harness' | 'none';
    model?: string;
    transcript: AgentTranscriptStep[];
    notes?: string;
    observations?: string[];
    testsPerformed?: string[];
    error?: string;
  };
  timeline: Array<{ at: string; phase: string; title: string; detail?: string }>;
  sandbox: {
    id: string;
    provider?: string;
    ratePerHour?: number;
    estimatedCostUsd?: number;
    costUsd?: number;
    runtimeSeconds?: number;
    destroyed: boolean;
  };
  logs: {
    evidenceJson?: string;
    straceExcerpt?: string;
    tcpdumpLog?: string;
  };
  meta: {
    durationMs: number;
    llmUsed: boolean;
    version: string;
  };
}

// ----- streaming events -----

export type ScanEvent =
  | { type: 'phase'; phase: string; title: string; status: 'start' | 'done' | 'error' | 'info'; detail?: string }
  | { type: 'log'; level: 'info' | 'warn' | 'error' | 'agent' | 'system'; message: string }
  | {
      type: 'sandbox';
      sandboxId: string;
      provider?: string;
      ratePerHour?: number;
      estimatedCostUsd?: number;
    }
  | {
      type: 'agent_step';
      index: number;
      kind: 'note' | 'tool_call' | 'tool_result' | 'error';
      tool?: string;
      title: string;
      detail?: string;
      output?: string;
    }
  | { type: 'cost'; elapsedMs: number; costUsd: number }
  | { type: 'kaboom'; destroyed: boolean; costUsd?: number; runtimeSeconds?: number; message?: string }
  | { type: 'report'; report: ScanReport }
  | { type: 'error'; message: string };
