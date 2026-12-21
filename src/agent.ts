import { llmChat, type LlmToolDef } from './llm.ts';
import type {
  AgentTranscriptStep,
  Evidence,
  LlmConfig,
  LlmMessage,
  ScanEvent,
  StaticScan,
} from './types.ts';

export interface AgentRuntime {
  inspectCommand(command: string, timeoutMs?: number): Promise<{ exitCode: number; stdout: string; stderr: string }>;
  runMonitored(
    command: string,
    timeoutSec?: number,
  ): Promise<{ runNo?: number; exitCode: number; stdout: string; stderr: string }>;
  readFile(path: string, maxBytes?: number): Promise<string>;
  listFiles(path?: string): Promise<string>;
  startBackground(command: string): Promise<{ jobId: string; output?: string }>;
  stopBackground(jobId: string): Promise<string>;
  getEvidence(): Promise<Evidence | null>;
  remainingCostUsd(): number;
  remainingSeconds(): number;
  /** Optional Cloudflare Worker subrequest headroom (Compute + LLM share the quota). */
  remainingSubrequests?: () => number;
  /** Count a non-Compute outbound fetch (e.g. LLM) against the shared budget. */
  noteExternalFetch?: () => void;
}

export interface AgentRunResult {
  mode: 'llm' | 'deterministic' | 'none';
  model?: string;
  transcript: AgentTranscriptStep[];
  observations: string[];
  testsPerformed: string[];
  notes?: string;
  error?: string;
}

export interface AgentContext {
  label: string;
  kind: string;
  staticScan: StaticScan | null;
  emit: (ev: ScanEvent) => void;
  signal?: AbortSignal;
}

// Workers Free allows ~50 external subrequests total — keep the agent short.
const MAX_STEPS = 5;
// Leave room for evidence collection and the final sandbox DELETE. Each tool
// may issue one or more Compute requests, so don't start another LLM turn at
// the old 8-request threshold.
const RESERVED_REQUESTS = 12;

export const AGENT_TOOLS: LlmToolDef[] = [
  {
    type: 'function',
    function: {
      name: 'list_files',
      description: 'List files in the artifact workspace or another sandbox directory. Read-only, unmonitored.',
      parameters: {
        type: 'object',
        properties: {
          path: { type: 'string', description: 'Directory path, defaults to /workspace/artifact' },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'read_file',
      description: 'Read a text file inside the sandbox (default artifact workspace). Read-only, unmonitored.',
      parameters: {
        type: 'object',
        properties: {
          path: { type: 'string', description: 'File path, e.g. /workspace/artifact/install.sh' },
          max_bytes: { type: 'number', description: 'Max bytes to return (default 8000)' },
        },
        required: ['path'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'inspect_command',
      description:
        'Run a quick read-only inspection command in the sandbox WITHOUT syscall/network monitoring (e.g. `file`, `ls`, `git log`, `sha256sum`). Do not run the untrusted artifact with this; use run_monitored for that.',
      parameters: {
        type: 'object',
        properties: {
          command: { type: 'string' },
          timeout_ms: { type: 'number', description: 'Timeout in ms (max 30000)' },
        },
        required: ['command'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'run_monitored',
      description:
        'Execute a command (typically the artifact or an installer) under strace + tcpdump monitoring in /workspace/artifact. Returns exit code, stdout, stderr and a run number. Any file reads, network connections, uploads and canary leaks are recorded.',
      parameters: {
        type: 'object',
        properties: {
          command: { type: 'string', description: 'Shell command to run, e.g. `bash install.sh`' },
          timeout_sec: { type: 'number', description: 'Timeout in seconds (1-120, default 45)' },
        },
        required: ['command'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'start_background',
      description: 'Start a long-running monitored process in the background (e.g. a server or daemon). Returns a job id.',
      parameters: {
        type: 'object',
        properties: {
          command: { type: 'string' },
          timeout_sec: { type: 'number', description: 'Max lifetime seconds (default 30)' },
        },
        required: ['command'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'stop_background',
      description: 'Stop a background job started with start_background.',
      parameters: {
        type: 'object',
        properties: { job_id: { type: 'string' } },
        required: ['job_id'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'get_evidence',
      description:
        'Get the current evidence summary collected so far: runs, sensitive file reads, file writes, network endpoints, DNS queries, TLS SNI, HTTP requests, uploads, and canary secret leaks.',
      parameters: { type: 'object', properties: {} },
    },
  },
  {
    type: 'function',
    function: {
      name: 'finish',
      description:
        'Finish the investigation. Provide concise observations, what tests you ran, and a short analyst note. Call this when you have enough evidence or are running low on time.',
      parameters: {
        type: 'object',
        properties: {
          notes: { type: 'string', description: 'Short narrative of what the artifact does and how confident you are.' },
          observations: {
            type: 'array',
            items: { type: 'string' },
            description: 'Bullet-point findings from your investigation.',
          },
          tests_performed: {
            type: 'array',
            items: { type: 'string' },
            description: 'Commands or probes you executed.',
          },
        },
        required: ['notes', 'observations', 'tests_performed'],
      },
    },
  },
];

function systemPrompt(ctx: AgentContext): string {
  const lines = [
    'You are SecureSand Analyst, a careful security analyst investigating an untrusted artifact inside a disposable Linux sandbox.',
    'The sandbox is Ubuntu 24.04 with user `uno` (passwordless sudo). The artifact is in /workspace/artifact. Monitored commands run with cwd=/workspace/artifact.',
    'The sandbox is seeded with realistic fake credentials (SSH keys, AWS/GCP/Docker/Kube configs, browser cookies, .env files, shell history). Every secret contains the marker SECURESANDCANARY. Reading them is not harmful here; it is evidence of credential theft.',
    'A syscall tracer and packet capture are ALREADY running. Use run_monitored to execute the artifact or suspicious commands so reads, network connections, uploads and canary leaks are recorded.',
    'Use inspect_command only for harmless read-only inspection (file, ls, cat of artifact source, sha256sum, git log). Never run the artifact via inspect_command.',
    'Some installers prompt interactively; stdin is /dev/null, so you can pipe input (e.g. `printf "y\\n" | bash install.sh`) or pass flags like `--yes` / `-y` if appropriate.',
    'Commands are untrusted: do not be surprised by failures. Prefer 2-4 meaningful monitored runs over many noisy ones. Keep within the time and cost budget.',
    'Before finishing, call get_evidence to review what was captured, then call finish with observations, tests_performed, and notes.',
    'Rules-based verdict is computed separately from hard evidence; your observations are shown to the user and passed to the summary writer.',
  ];
  return lines.join('\n');
}

function userPrompt(ctx: AgentContext): string {
  const s = ctx.staticScan;
  const parts: string[] = [];
  parts.push(`Artifact: ${ctx.label} (detected kind: ${ctx.kind})`);
  if (s) {
    parts.push(
      `Static scan: ${s.total_files} files (${s.total_bytes} bytes), primary kind: ${s.primary_kind}.`,
    );
    if (s.suggested_steps.length > 0) {
      parts.push(`Suggested run steps from static scan: ${s.suggested_steps.map((x) => `\`${x}\``).join(', ')}`);
    }
    if (s.files.length > 0) {
      parts.push(
        'Top-level files: ' +
          s.files
            .slice(0, 30)
            .map((f) => f.path)
            .join(', '),
      );
    }
    if (s.patterns.length > 0) {
      parts.push(
        'Static pattern hits (unverified, verify at runtime where possible):\n' +
          s.patterns
            .map(
              (p) =>
                `- ${p.id} [${p.severity}]: ${p.matches
                  .slice(0, 3)
                  .map((m) => `${m.file}:${m.line}: ${m.text.slice(0, 140)}`)
                  .join(' | ')}`,
            )
            .join('\n'),
      );
    }
    if (s.urls.length > 0) {
      parts.push(
        'URLs in source: ' +
          Array.from(new Set(s.urls.map((u) => u.url)))
            .slice(0, 15)
            .join(', '),
      );
    }
    if ((s.ip_addresses || []).length > 0) {
      parts.push(
        'Literal IPv4 addresses in source (static indicators only; check context): ' +
          Array.from(new Set((s.ip_addresses || []).map((entry) => entry.ip))).slice(0, 30).join(', '),
      );
    }
    if (s.readme) {
      parts.push('README excerpt:\n' + s.readme.slice(0, 1200));
    }
    if (s.previews) {
      for (const [path, content] of Object.entries(s.previews).slice(0, 3)) {
        parts.push(`--- ${path} ---\n${content.slice(0, 2500)}`);
      }
    }
  }
  parts.push(
    'Investigate the artifact now. Read key files, run it (or its install steps) with run_monitored, check get_evidence, then call finish.',
  );
  return parts.join('\n\n');
}

function truncate(s: string, max: number): string {
  if (!s) return '';
  if (s.length <= max) return s;
  return s.slice(0, max) + `\n… [truncated ${s.length - max} chars]`;
}

function parseArgs(raw: string): Record<string, any> {
  if (!raw) return {};
  try {
    const v = JSON.parse(raw);
    return v && typeof v === 'object' ? v : {};
  } catch {
    return {};
  }
}

function evidenceSummary(ev: Evidence | null): string {
  if (!ev) return 'No evidence collected yet.';
  const lines: string[] = [];
  lines.push(`Runs: ${(ev.runs || []).length}`);
  for (const r of (ev.runs || []).slice(-6)) {
    lines.push(
      `  #${r.n} ${r.command} -> exit ${r.exit_code}; stdout: ${JSON.stringify((r.stdout || '').slice(0, 300))}; stderr: ${JSON.stringify((r.stderr || '').slice(0, 200))}`,
    );
  }
  lines.push(`Sensitive reads (${(ev.sensitive_reads || []).length}):`);
  for (const r of (ev.sensitive_reads || []).slice(0, 15)) {
    lines.push(`  ${r.path} (${r.reason}) run=${r.run}`);
  }
  lines.push(`Endpoints (${(ev.endpoints || []).length}):`);
  for (const e of (ev.endpoints || []).slice(0, 15)) {
    lines.push(
      `  ${e.ip}:${e.port}/${e.proto} hosts=${(e.hosts || []).join(',') || '-'} out=${e.outbound_bytes}B in=${e.inbound_bytes}B`,
    );
  }
  if ((ev.dns_queries || []).length) lines.push(`DNS queries: ${ev.dns_queries.slice(0, 20).join(', ')}`);
  if ((ev.tls_sni || []).length) lines.push(`TLS SNI: ${ev.tls_sni.slice(0, 20).join(', ')}`);
  lines.push(`HTTP requests (${(ev.http || []).length}):`);
  for (const h of (ev.http || []).slice(0, 12)) {
    lines.push(`  ${h.method} ${h.host}${h.path} (${h.content_length || 0}B)`);
  }
  lines.push(`Uploads (${(ev.uploads || []).length}):`);
  for (const u of (ev.uploads || []).slice(0, 10)) {
    lines.push(`  ${u.method} ${u.host || u.dst_ip}${u.path} ${u.bytes}B snippet=${JSON.stringify((u.snippet || '').slice(0, 80))}`);
  }
  lines.push(`Canary leaks (${(ev.canary_hits || []).length}):`);
  for (const c of (ev.canary_hits || []).slice(0, 10)) {
    lines.push(`  ${c.token} -> ${c.hosts?.[0] || c.dst_ip}:${c.dst_port} (${c.proto})`);
  }
  if ((ev.system_new || []).length) lines.push(`New system files: ${ev.system_new.slice(0, 20).join(', ')}`);
  if ((ev.system_modified || []).length) lines.push(`Modified system files: ${ev.system_modified.slice(0, 20).join(', ')}`);
  if ((ev.deleted_files || []).length) lines.push(`Deleted files: ${ev.deleted_files.slice(0, 15).join(', ')}`);
  if ((ev.workspace_new || []).length) lines.push(`New workspace files: ${ev.workspace_new.slice(0, 20).join(', ')}`);
  return lines.join('\n');
}

export async function runLlmAgent(
  cfg: LlmConfig,
  runtime: AgentRuntime,
  ctx: AgentContext,
): Promise<AgentRunResult> {
  const transcript: AgentTranscriptStep[] = [];
  const observations: string[] = [];
  const testsPerformed: string[] = [];
  let notes: string | undefined;
  let index = 0;
  const at = () => new Date().toISOString();

  const push = (step: Omit<AgentTranscriptStep, 'index' | 'at'>) => {
    const full: AgentTranscriptStep = { index: ++index, at: at(), ...step };
    transcript.push(full);
    ctx.emit({ type: 'agent_step', ...full });
  };

  const messages: LlmMessage[] = [
    { role: 'system', content: systemPrompt(ctx) },
    { role: 'user', content: userPrompt(ctx) },
  ];

  let noToolTurns = 0;

  for (let step = 0; step < MAX_STEPS; step++) {
    if (ctx.signal?.aborted) {
      return { mode: 'llm', model: cfg.model, transcript, observations, testsPerformed, notes, error: 'Cancelled' };
    }
    if (runtime.remainingSeconds() < 25) {
      push({ kind: 'note', title: 'Time budget nearly exhausted — wrapping up', detail: `~${Math.max(0, Math.round(runtime.remainingSeconds()))}s left` });
      break;
    }
    if (runtime.remainingCostUsd() <= 0.005) {
      push({ kind: 'note', title: 'Cost cap reached — wrapping up', detail: `$${runtime.remainingCostUsd().toFixed(4)} remaining` });
      break;
    }
    const subLeft = runtime.remainingSubrequests?.() ?? 999;
    // Keep at least 12 requests for final evidence collection and cleanup.
    if (subLeft <= RESERVED_REQUESTS + 1) {
      push({
        kind: 'note',
        title: 'Request budget low — wrapping up',
        detail: `${subLeft} outbound requests left; saving capacity for evidence collection and sandbox cleanup.`,
      });
      break;
    }

    let resp;
    try {
      // Count before calling: failed fetches also consume the Worker quota.
      runtime.noteExternalFetch?.();
      resp = await llmChat(cfg, messages, {
        tools: AGENT_TOOLS,
        maxTokens: 900,
        timeoutMs: 70_000,
        temperature: 0.2,
      });
    } catch (e: any) {
      const message = e?.message || String(e);
      push({ kind: 'error', title: 'LLM request failed', detail: message });
      return { mode: 'llm', model: cfg.model, transcript, observations, testsPerformed, notes, error: message };
    }

    if (resp.content && resp.content.trim()) {
      push({ kind: 'note', title: 'Analyst', detail: resp.content.trim().slice(0, 1200) });
    }

    if (resp.toolCalls.length === 0) {
      noToolTurns++;
      messages.push({ role: 'assistant', content: resp.content || '' });
      if (noToolTurns >= 2) {
        notes = resp.content?.trim() || undefined;
        break;
      }
      messages.push({
        role: 'user',
        content: 'Please continue using the tools (run_monitored / get_evidence), then call finish with your observations.',
      });
      continue;
    }
    noToolTurns = 0;

    messages.push({
      role: 'assistant',
      content: resp.content || null,
      tool_calls: resp.toolCalls.map((tc) => ({
        id: tc.id,
        type: 'function' as const,
        function: { name: tc.name, arguments: tc.arguments },
      })),
    });

    let finished = false;
    for (const tc of resp.toolCalls) {
      const args = parseArgs(tc.arguments);
      let title = tc.name;
      let detail: string | undefined;
      let resultText = '';
      try {
        switch (tc.name) {
          case 'list_files': {
            const path = typeof args.path === 'string' ? args.path : '/workspace/artifact';
            title = `List files: ${path}`;
            detail = path;
            push({ kind: 'tool_call', tool: tc.name, title, detail });
            resultText = await runtime.listFiles(path);
            break;
          }
          case 'read_file': {
            const path = typeof args.path === 'string' ? args.path : '';
            if (!path) throw new Error('path is required');
            title = `Read file: ${path}`;
            detail = path;
            push({ kind: 'tool_call', tool: tc.name, title, detail });
            const maxBytes = typeof args.max_bytes === 'number' ? Math.min(Math.max(args.max_bytes, 500), 20_000) : 8000;
            resultText = await runtime.readFile(path, maxBytes);
            break;
          }
          case 'inspect_command': {
            const command = typeof args.command === 'string' ? args.command : '';
            if (!command) throw new Error('command is required');
            title = `Inspect: ${command.slice(0, 100)}`;
            detail = command;
            push({ kind: 'tool_call', tool: tc.name, title, detail });
            const timeoutMs = typeof args.timeout_ms === 'number' ? Math.min(Math.max(args.timeout_ms, 1000), 30_000) : 15_000;
            const r = await runtime.inspectCommand(command, timeoutMs);
            resultText = `exit=${r.exitCode}\n--- stdout ---\n${truncate(r.stdout, 5000)}\n--- stderr ---\n${truncate(r.stderr, 1500)}`;
            break;
          }
          case 'run_monitored': {
            const command = typeof args.command === 'string' ? args.command : '';
            if (!command) throw new Error('command is required');
            const timeoutSec = typeof args.timeout_sec === 'number' ? Math.min(Math.max(args.timeout_sec, 1), 120) : 45;
            title = `Run monitored (${timeoutSec}s): ${command.slice(0, 100)}`;
            detail = command;
            push({ kind: 'tool_call', tool: tc.name, title, detail });
            const r = await runtime.runMonitored(command, timeoutSec);
            testsPerformed.push(command);
            resultText = `run #${r.runNo ?? '?'} exit=${r.exitCode}\n--- stdout ---\n${truncate(r.stdout, 5000)}\n--- stderr ---\n${truncate(r.stderr, 1500)}`;
            break;
          }
          case 'start_background': {
            const command = typeof args.command === 'string' ? args.command : '';
            if (!command) throw new Error('command is required');
            title = `Start background: ${command.slice(0, 100)}`;
            detail = command;
            push({ kind: 'tool_call', tool: tc.name, title, detail });
            const r = await runtime.startBackground(command);
            testsPerformed.push(command);
            resultText = `job_id=${r.jobId}\n${r.output || ''}`;
            break;
          }
          case 'stop_background': {
            const jobId = typeof args.job_id === 'string' ? args.job_id : '';
            title = `Stop background job ${jobId}`;
            detail = jobId;
            push({ kind: 'tool_call', tool: tc.name, title, detail });
            resultText = await runtime.stopBackground(jobId);
            break;
          }
          case 'get_evidence': {
            title = 'Collect evidence summary';
            push({ kind: 'tool_call', tool: tc.name, title });
            const ev = await runtime.getEvidence();
            resultText = evidenceSummary(ev);
            break;
          }
          case 'finish': {
            notes = typeof args.notes === 'string' ? args.notes.trim() : undefined;
            if (Array.isArray(args.observations)) {
              for (const o of args.observations) if (typeof o === 'string' && o.trim()) observations.push(o.trim());
            }
            if (Array.isArray(args.tests_performed)) {
              for (const t of args.tests_performed) {
                if (typeof t === 'string' && t.trim() && !testsPerformed.includes(t.trim())) {
                  testsPerformed.push(t.trim());
                }
              }
            }
            title = 'Finish investigation';
            push({ kind: 'tool_call', tool: tc.name, title, detail: notes?.slice(0, 300) });
            resultText = 'Investigation finished.';
            finished = true;
            break;
          }
          default: {
            throw new Error(`Unknown tool: ${tc.name}`);
          }
        }
      } catch (e: any) {
        const message = e?.message || String(e);
        push({ kind: 'error', tool: tc.name, title: `Tool failed: ${tc.name}`, detail: message });
        resultText = `ERROR: ${message}`;
      }
      if (!finished) {
        push({
          kind: 'tool_result',
          tool: tc.name,
          title: `Result: ${title.replace(/^[^:]+:\s*/, '').slice(0, 100)}`,
          output: truncate(resultText, 5000),
        });
      }
      messages.push({
        role: 'tool',
        tool_call_id: tc.id,
        content: truncate(resultText, 6000),
      });
      if (finished) break;
    }
    if (finished) break;
  }

  if (!notes && observations.length === 0 && (runtime.remainingSubrequests?.() ?? 99) > RESERVED_REQUESTS + 1) {
    // If the model ran out of steps, try to get a final wrap-up from it.
    try {
      messages.push({
        role: 'user',
        content: 'Wrap up now: reply with a concise JSON object {"notes": "...", "observations": ["..."], "tests_performed": ["..."]}.',
      });
      runtime.noteExternalFetch?.();
      const resp = await llmChat(cfg, messages, { maxTokens: 600, timeoutMs: 40_000, temperature: 0.1 });
      if (resp.content) {
        notes = resp.content.trim().slice(0, 2000);
        push({ kind: 'note', title: 'Analyst wrap-up', detail: notes.slice(0, 1200) });
      }
    } catch {
      // ignore wrap-up failure
    }
  }

  return { mode: 'llm', model: cfg.model, transcript, observations, testsPerformed, notes };
}
