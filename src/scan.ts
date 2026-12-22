import { analyzeEvidence, buildLlmEvidenceBrief } from './analyze.ts';
import { runLlmAgent, type AgentRuntime, type AgentRunResult } from './agent.ts';
import { ComputeClient, ComputeError, shellQuote } from './compute.ts';
import {
  buildAgentMission,
  buildHarnessInstallScript,
  harnessRunCommand,
  parseHarnessInstallOutput,
  stripAnsi,
  writeHarnessFilesCommands,
  type HarnessId,
  type HarnessSetupResult,
} from './harness.ts';
import { extractRemotePipeInstaller, resolveInput, InputError } from './input.ts';
import { llmChat, parseJsonLoose } from './llm.ts';
import type {
  AgentTranscriptStep,
  Evidence,
  HarnessReport,
  LlmConfig,
  SandboxInfo,
  ScanEvent,
  ScanReport,
  StaticScan,
} from './types.ts';

export const COST_CAP_USD = 0.1;
export const IDLE_TIMEOUT_MS = 120_000;
export const SCAN_BUDGET_MS = 240_000;
/** Coding-agent runs need time to install the harness and explore the repo. */
export const HARNESS_BUDGET_MS = 420_000;
export const APP_VERSION = '0.1.0';

const EMPTY_STATIC: StaticScan = {
  total_files: 0,
  total_bytes: 0,
  files: [],
  previews: {},
  readme: '',
  patterns: [],
  urls: [],
  ip_addresses: [],
  domains: [],
  primary_kind: 'unknown',
  suggested_steps: [],
  single_file: null,
};

const EMPTY_EVIDENCE: Evidence = {
  runs: [],
  sensitive_reads: [],
  file_writes: [],
  connects: [],
  execs: [],
  http: [],
  uploads: [],
  canary_hits: [],
  tls_sni: [],
  dns_queries: [],
  dns_map: {},
  endpoints: [],
  workspace_new: [],
  workspace_modified: [],
  system_new: [],
  system_modified: [],
  deleted_files: [],
};

export interface ScanOptions {
  input: string;
  computeApiKey: string;
  computeBaseUrl?: string;
  llm?: LlmConfig | null;
  emit: (ev: ScanEvent) => void;
  signal?: AbortSignal;
  skipLlm?: boolean;
  /** Run an in-sandbox coding agent (OpenCode) that explores and executes the
   * artifact. Requires a configured LLM endpoint. */
  harness?: HarnessId | 'off' | 'auto';
  scanBudgetMs?: number;
  costCapUsd?: number;
  /** Optional pre-created client (tests). */
  client?: ComputeClient;
  version?: string;
  /**
   * Contents of the sandbox harness scripts keyed by filename. Node supplies
   * these from disk; the Cloudflare Worker supplies them as bundled text.
   */
  scripts?: Record<string, string>;
}

const snapshotFind = (sudo: string) => `${sudo}find /home /root /workspace /etc /usr/local/bin /opt /var/spool/cron /tmp -xdev \\
  -path /tmp/monitor -prune -o \\
  -path /tmp/.computesdk -prune -o \\
  -path '/tmp/systemd-private-*' -prune -o \\
  -path '/tmp/snap-private-tmp' -prune -o \\
  -printf '%p\\t%T@\\t%s\\n' > `;

function base64Encode(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

function num(v: unknown): number | undefined {
  return typeof v === 'number' && Number.isFinite(v) ? v : undefined;
}

function parseRunOutput(raw: string): { exitCode: number; stdout: string; stderr: string } {
  const m = raw.match(/=== exit code: (-?\d+) \(timeout \d+s\) ===/);
  const exitCode = m ? Number(m[1]) : -1;
  const stdoutMarker = '=== stdout ===\n';
  const stderrMarker = '\n=== stderr ===\n';
  const si = raw.indexOf(stdoutMarker);
  const ei = raw.indexOf(stderrMarker, si >= 0 ? si : 0);
  let stdout = '';
  let stderr = '';
  if (si >= 0) {
    const start = si + stdoutMarker.length;
    stdout = ei >= 0 ? raw.slice(start, ei) : raw.slice(start);
    if (ei >= 0) stderr = raw.slice(ei + stderrMarker.length);
  }
  return { exitCode, stdout, stderr: stderr.replace(/\n$/, '') };
}

function parseStatic(raw: string): StaticScan | null {
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object') return null;
    return { ...EMPTY_STATIC, ...parsed };
  } catch {
    const obj = parseJsonLoose<StaticScan>(raw);
    return obj ? { ...EMPTY_STATIC, ...obj } : null;
  }
}

function parseEvidence(raw: string): Evidence | null {
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object') return null;
    return { ...EMPTY_EVIDENCE, ...parsed };
  } catch {
    const obj = parseJsonLoose<Evidence>(raw);
    return obj ? { ...EMPTY_EVIDENCE, ...obj } : null;
  }
}

export async function runScan(opts: ScanOptions): Promise<ScanReport> {
  const emit = (ev: ScanEvent) => {
    try {
      opts.emit(ev);
    } catch {
      // client went away; ignore
    }
  };
  const startedAt = Date.now();
  const startedIso = new Date(startedAt).toISOString();
  const version = opts.version || APP_VERSION;
  const costCapUsd = opts.costCapUsd ?? COST_CAP_USD;
  const llmReady = Boolean(opts.llm && !opts.skipLlm);
  const wantHarness = llmReady && (opts.harness === 'opencode' || opts.harness === 'auto');
  const scanBudgetMs = opts.scanBudgetMs ?? (wantHarness ? HARNESS_BUDGET_MS : SCAN_BUDGET_MS);
  const signal = opts.signal;
  const throwIfAborted = () => {
    if (signal?.aborted) {
      const err = new Error('Scan cancelled by client');
      err.name = 'AbortError';
      throw err;
    }
  };
  const timeline: ScanReport['timeline'] = [];
  const logs: ScanReport['logs'] = {};
  let currentPhase = 'init';

  const addTimeline = (phase: string, title: string, detail?: string) => {
    timeline.push({ at: new Date().toISOString(), phase, title, detail });
  };
  const phase = (p: string, title: string, status: 'start' | 'done' | 'error' | 'info', detail?: string) => {
    if (status === 'start') currentPhase = p;
    addTimeline(p, title, detail);
    emit({ type: 'phase', phase: p, title, status, detail });
  };
  const log = (level: 'info' | 'warn' | 'error' | 'agent' | 'system', message: string) => {
    emit({ type: 'log', level, message });
  };

  // ----- resolve input -----
  phase('input', 'Detecting input', 'start');
  let resolved;
  try {
    resolved = resolveInput(opts.input);
  } catch (e: any) {
    const message = e instanceof InputError ? e.message : `Could not understand input: ${e?.message || e}`;
    phase('input', 'Input rejected', 'error', message);
    emit({ type: 'error', message });
    throw e;
  }
  phase('input', 'Input detected', 'done', resolved.label);

  const client = opts.client ?? new ComputeClient(opts.computeApiKey, opts.computeBaseUrl);
  const apiKey = (opts.computeApiKey || '').trim();
  if (!opts.client && !apiKey) {
    const message = 'Missing Compute SDK API key. Add it in Settings (stored in your browser only).';
    emit({ type: 'error', message });
    throw new ComputeError(message, 401);
  }

  // ----- plan / budget -----
  throwIfAborted();
  phase('sandbox', 'Requesting sandbox quote', 'start');
  let ratePerSecond: number | undefined;
  const plan = await client.planSandbox({ size: 'xsmall', label: 'securesand-scan', timeoutMs: 300_000 });
  if (plan) {
    if (plan.ok === false) {
      const message = `ComputeSDK declined the sandbox: ${plan.reason || 'not enough credit or capacity'}`;
      phase('sandbox', 'Sandbox request declined', 'error', message);
      emit({ type: 'error', message });
      throw new ComputeError(message, 402);
    }
    ratePerSecond = plan.ratePerSecond;
    if (plan.ratePerSecond) {
      log('info', `Quoted rate: $${(plan.ratePerSecond * 3600).toFixed(4)}/hour (cap $${costCapUsd.toFixed(2)})`);
    }
  } else {
    log('info', 'Quote unavailable — using default time budget');
  }

  const costCapMs = ratePerSecond && ratePerSecond > 0 ? Math.floor((costCapUsd / ratePerSecond) * 1000) : Infinity;
  if (costCapMs < 25_000) {
    const message = `ComputeSDK rate ($${(ratePerSecond! * 3600).toFixed(2)}/hr) is too expensive for the $${costCapUsd.toFixed(2)} per-scan cap.`;
    phase('sandbox', 'Cost cap too low for sandbox rate', 'error', message);
    emit({ type: 'error', message });
    throw new ComputeError(message, 402);
  }
  const effectiveBudgetMs = Math.min(scanBudgetMs, Number.isFinite(costCapMs) ? Math.max(15_000, costCapMs - 8_000) : scanBudgetMs);
  const scanDeadline = startedAt + effectiveBudgetMs;
  const sandboxTimeoutMs = Math.min(
    480_000,
    Number.isFinite(costCapMs) ? costCapMs + 15_000 : scanBudgetMs + 60_000,
    effectiveBudgetMs + 90_000,
  );

  const elapsedMs = () => Date.now() - startedAt;
  const currentCostUsd = () => (ratePerSecond ? (elapsedMs() / 1000) * ratePerSecond : 0);
  let lastCostEmit = 0;
  const emitCost = (force = false) => {
    const now = Date.now();
    if (!force && now - lastCostEmit < 700) return;
    lastCostEmit = now;
    emit({ type: 'cost', elapsedMs: elapsedMs(), costUsd: currentCostUsd() });
  };
  const remainingCostUsd = () => Math.max(0, costCapUsd - currentCostUsd());
  const remainingSeconds = () => Math.max(0, (scanDeadline - Date.now()) / 1000);

  let sandbox: SandboxInfo | null = null;
  let destroyed = false;
  let destroyInFlight: Promise<boolean> | null = null;
  let reaperTimer: ReturnType<typeof setInterval> | null = null;
  let lastActivity = Date.now();
  let activeOps = 0;
  const touch = () => {
    lastActivity = Date.now();
  };

  const destroyNow = async (reason: string): Promise<boolean> => {
    if (!sandbox || destroyed) return destroyed;
    if (destroyInFlight) return destroyInFlight;
    destroyInFlight = (async () => {
      const runtimeSeconds = elapsedMs() / 1000;
      const costUsd = currentCostUsd();
      try {
        // Reserve capacity: force one destroy attempt even if the soft budget is tight.
        if (client.remainingSubrequests() < 1) {
          client.subrequestBudget = client.subrequestCount + 1;
        }
        await client.destroySandbox(sandbox!.id);
        destroyed = true;
        log('system', `Sandbox ${sandbox!.id} cleaned up (${reason}).`);
        emit({ type: 'kaboom', destroyed: true, costUsd, runtimeSeconds, message: reason });
        phase('kaboom', 'Sandbox cleaned up', 'done', reason);
        return true;
      } catch (e: any) {
        const msg = e?.message || String(e);
        // Don't spam the same fatal Worker-limit error twice.
        if (/too many subrequests/i.test(msg)) {
          log('warn', `Could not clean up sandbox ${sandbox!.id}: Worker request budget exhausted. It will expire on its own.`);
          emit({
            type: 'kaboom',
            destroyed: false,
            costUsd,
            runtimeSeconds,
            message: 'Cleanup deferred — sandbox will time out on the provider side.',
          });
          phase('kaboom', 'Cleanup deferred', 'done', 'sandbox timeout will reclaim it');
        } else {
          log('error', `Failed to clean up sandbox ${sandbox!.id}: ${msg}`);
          emit({ type: 'kaboom', destroyed: false, costUsd, runtimeSeconds, message: `Cleanup failed: ${msg}` });
          phase('kaboom', 'Sandbox cleanup failed', 'error', msg);
        }
        return false;
      } finally {
        destroyInFlight = null;
      }
    })();
    return destroyInFlight;
  };

  try {
    // ----- create sandbox -----
    throwIfAborted();
    try {
      sandbox = await client.createSandbox({
        size: 'xsmall',
        label: `securesand-${resolved.kind}`,
        timeoutMs: Math.round(sandboxTimeoutMs),
      });
    } catch (e: any) {
      const message =
        e instanceof ComputeError
          ? e.status === 401 || e.status === 403
            ? 'ComputeSDK rejected the API key. Check it in Settings.'
            : `Could not create sandbox: ${e.message}`
          : `Could not create sandbox: ${e?.message || e}`;
      phase('sandbox', 'Sandbox creation failed', 'error', message);
      emit({ type: 'error', message });
      throw e;
    }
    ratePerSecond = sandbox.ratePerSecond ?? ratePerSecond;
    emit({
      type: 'sandbox',
      sandboxId: sandbox.id,
      provider: sandbox.provider,
      ratePerHour: sandbox.ratePerHour,
      estimatedCostUsd: sandbox.estimatedCostUsd,
    });
    log(
      'system',
      `Sandbox ${sandbox.id} ready on ${sandbox.provider || 'unknown provider'}${
        sandbox.ratePerHour ? ` ($${sandbox.ratePerHour.toFixed(4)}/hr)` : ''
      }`,
    );
    phase('sandbox', 'Sandbox created', 'done', `${sandbox.provider || 'compute'} · ${sandbox.id.slice(0, 8)}`);
    emitCost(true);

    // Idle reaper: destroy 2 minutes after last interaction (safety net).
    reaperTimer = setInterval(() => {
      if (!sandbox || destroyed || activeOps > 0) return;
      if (Date.now() - lastActivity > IDLE_TIMEOUT_MS) {
        log('warn', 'Idle reaper: no interaction for 2 minutes — destroying sandbox.');
        void destroyNow('idle timeout (2 minutes)');
      }
    }, 5_000);
    reaperTimer.unref?.();

    const sbId = sandbox.id;
    const runCmd = async (command: string, timeoutMs = 60_000) => {
      throwIfAborted();
      touch();
      activeOps++;
      try {
        const r = await client.runCommand(sbId, command, timeoutMs);
        emitCost();
        return r;
      } finally {
        activeOps--;
        touch();
      }
    };
    const runBash = async (script: string, timeoutMs = 60_000) => {
      return runCmd(`bash -c ${shellQuote(script)}`, timeoutMs);
    };

    // ----- upload monitoring scripts + decoys -----
    phase('setup', 'Preparing sandbox tools', 'start', 'checking for strace, tcpdump, and sudo');
    const idRes = await runCmd('id -u', 10_000);
    const isRoot = idRes.stdout.trim() === '0';
    const sudoPrefix = isRoot ? '' : 'sudo ';
    const bootstrap = `set -u
mkdir -p /tmp/monitor/runs 2>/dev/null || true
TARGET_USER="$(id -un)"
TARGET_HOME="\${HOME:-/root}"
if [ "$(id -u)" = "0" ]; then
  if ! id uno >/dev/null 2>&1; then
    useradd -m -s /bin/bash uno >/dev/null 2>&1 || adduser -D -s /bin/sh uno >/dev/null 2>&1 || true
  fi
  if id uno >/dev/null 2>&1; then TARGET_USER=uno; TARGET_HOME=/home/uno; fi
fi
SUDO=""
if [ "$(id -u)" != "0" ]; then SUDO="sudo"; fi
$SUDO mkdir -p /workspace/artifact /tmp/monitor/runs 2>/dev/null || mkdir -p /workspace/artifact /tmp/monitor/runs 2>/dev/null || true
$SUDO chown -R "$TARGET_USER" /workspace 2>/dev/null || true
need=""
for t in strace tcpdump sudo curl; do command -v "$t" >/dev/null 2>&1 || need="$need $t"; done
if [ -n "$need" ]; then
  if command -v apt-get >/dev/null 2>&1; then
    if ! $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $need >/tmp/monitor/install.log 2>&1; then
      $SUDO env DEBIAN_FRONTEND=noninteractive apt-get update -qq >>/tmp/monitor/install.log 2>&1 || true
      $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $need >>/tmp/monitor/install.log 2>&1 || true
    fi
  elif command -v apk >/dev/null 2>&1; then
    $SUDO apk add --no-cache $need >/tmp/monitor/install.log 2>&1 || true
  elif command -v dnf >/dev/null 2>&1; then
    $SUDO dnf install -y -q $need >/tmp/monitor/install.log 2>&1 || true
  elif command -v yum >/dev/null 2>&1; then
    $SUDO yum install -y -q $need >/tmp/monitor/install.log 2>&1 || true
  fi
fi
if [ "$(id -u)" = "0" ] && id uno >/dev/null 2>&1 && command -v sudo >/dev/null 2>&1; then
  mkdir -p /etc/sudoers.d
  echo 'uno ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/99-securesand-uno
  chmod 440 /etc/sudoers.d/99-securesand-uno
fi
if [ "$(id -u)" = "0" ]; then
  chown -R "$TARGET_USER" /tmp/monitor /workspace 2>/dev/null || true
fi
cat > /tmp/monitor/env.sh <<EOF
SECURESAND_USER='$TARGET_USER'
SECURESAND_HOME='$TARGET_HOME'
EOF
chmod 644 /tmp/monitor/env.sh
echo "user=$TARGET_USER home=$TARGET_HOME strace=$(command -v strace || echo missing) tcpdump=$(command -v tcpdump || echo missing)"
`;
    const boot = await runCmd(`bash -c ${shellQuote(bootstrap)}`, 120_000);
    log('info', `Sandbox bootstrap: ${(boot.stdout || boot.stderr).trim().slice(0, 400)}`);
    if (boot.exitCode !== 0) throw new ComputeError(`Could not prepare sandbox: ${boot.stderr.slice(0, 200)}`);
    phase('setup', 'Sandbox tools ready', 'done', 'strace and tcpdump checked');
    phase('setup', 'Uploading monitoring scripts', 'start', '4 harness files');
    const scriptFiles: Array<[string, string, boolean]> = [
      ['decoys.sh', '/tmp/monitor/decoys.sh', true],
      ['run_monitored.sh', '/tmp/monitor/run_monitored.sh', true],
      ['evidence.py', '/tmp/monitor/evidence.py', true],
      ['static_scan.py', '/tmp/monitor/static_scan.py', true],
    ];
    // Pack all harness scripts into one base64 bundle so upload costs a handful
    // of requests instead of ~13 separate mkdir/chunk/finalize round trips.
    // This matters on Cloudflare Workers' per-request subrequest limit.
    const bundleJson = JSON.stringify(
      Object.fromEntries(
        scriptFiles.map(([localName]) => {
          const content = opts.scripts?.[localName];
          if (typeof content !== 'string') {
            throw new ComputeError(`Sandbox script ${localName} is missing from this runtime.`);
          }
          return [localName, content];
        }),
      ),
    );
    const scriptPayload = base64Encode(bundleJson);
    await runCmd('mkdir -p /tmp/monitor/runs && rm -f /tmp/monitor/bundle.b64 /tmp/monitor/bundle.json', 30_000);
    for (let i = 0; i < scriptPayload.length; i += 48_000) {
      await runCmd(`printf '%s' '${scriptPayload.slice(i, i + 48_000)}' >> /tmp/monitor/bundle.b64`, 30_000);
    }
    const unpackRes = await runBash(
      `set -e
cd /tmp/monitor
base64 -d bundle.b64 > bundle.json
rm -f bundle.b64
python3 - <<'PY'
import json, os
data = json.load(open('/tmp/monitor/bundle.json'))
for name, content in data.items():
    path = '/tmp/monitor/' + name
    with open(path, 'w') as f:
        f.write(content)
    os.chmod(path, 0o755)
os.remove('/tmp/monitor/bundle.json')
print('unpacked ' + ', '.join(sorted(data)))
PY`,
      30_000,
    );
    if (unpackRes.exitCode !== 0) {
      throw new ComputeError(`Could not upload monitoring scripts: ${(unpackRes.stderr || unpackRes.stdout).slice(0, 300)}`);
    }
    phase('setup', 'Monitoring scripts uploaded', 'done');
    phase('setup', 'Planting fake credentials', 'start');
    const decoys = await runCmd('/tmp/monitor/decoys.sh', 60_000);
    if (decoys.exitCode !== 0) {
      throw new ComputeError(`Could not plant decoys: ${decoys.stderr.slice(0, 300) || decoys.stdout.slice(0, 300)}`);
    }
    phase('setup', 'Monitoring harness ready', 'done', 'decoy credentials planted');

    // ----- optional coding-agent harness (installed before monitors so its own
    // install/network activity is never attributed to the artifact) -----
    let harnessSetup: HarnessSetupResult | null = null;
    let harnessMission = '';
    let harnessRunNo: number | undefined;
    const harnessState: HarnessReport = { id: 'opencode', status: 'off' };
    if (wantHarness && opts.llm) {
      phase('harness', 'Installing coding agent', 'start', 'opencode');
      try {
        const installRes = await runCmd(buildHarnessInstallScript(), 150_000);
        harnessSetup = parseHarnessInstallOutput(installRes.stdout);
        if (!harnessSetup.ok) {
          harnessSetup.error = (installRes.stderr || harnessSetup.error || 'install failed').slice(0, 400);
          log('warn', `Coding agent install failed: ${harnessSetup.error}`);
          harnessState.status = 'unavailable';
          harnessState.error = harnessSetup.error;
          phase('harness', 'Coding agent unavailable', 'error', harnessSetup.error.slice(0, 160));
        } else {
          harnessState.status = 'off';
          harnessState.version = harnessSetup.version;
          harnessState.model = opts.llm.model;
          try {
            harnessState.endpoint = new URL(opts.llm.baseUrl).hostname;
          } catch {
            // baseUrl not a URL — skip endpoint label
          }
          harnessState.note =
            'Your LLM key was present inside the sandbox while untrusted code ran. If the verdict is dangerous, rotate that key.';
          log('info', `Coding agent ready: opencode ${harnessSetup.version || '(unknown version)'} -> ${harnessState.endpoint || 'LLM endpoint'}`);
          phase('harness', 'Coding agent ready', 'done', `opencode ${harnessSetup.version || ''}`.trim());
        }
      } catch (e: any) {
        harnessSetup = { ok: false, error: e?.message || String(e) };
        harnessState.status = 'unavailable';
        harnessState.error = harnessSetup.error || 'setup failed';
        log('warn', `Coding agent setup failed: ${harnessState.error}`);
        phase('harness', 'Coding agent unavailable', 'error', harnessState.error.slice(0, 160));
      }
    }

    // ----- fetch artifact -----
    phase('fetch', 'Fetching artifact into sandbox', 'start', resolved.label);
    let fetchOut = '';
    let remoteInstallerSource: string | null = null;
    try {
      if (resolved.fetch.mode === 'git') {
        const url = resolved.fetch.url!;
        const branchArg = resolved.fetch.branch ? `--branch ${shellQuote(resolved.fetch.branch)} ` : '';
        const script = `set -euo pipefail
rm -rf /tmp/fetch && mkdir -p /tmp/fetch
export GIT_TERMINAL_PROMPT=0
git clone --depth 1 --single-branch ${branchArg}-- ${shellQuote(url)} /tmp/fetch/repo 2>&1 | tail -n 15
cp -a /tmp/fetch/repo/. /workspace/artifact/
rm -rf /workspace/artifact/.git
chmod -R u+rwX /workspace/artifact 2>/dev/null || true
find /workspace/artifact -maxdepth 2 -not -path '*/.git/*' | sed -n '1,40p'`;
        const r = await runBash(script, 110_000);
        fetchOut = r.stdout;
        if (r.exitCode !== 0) throw new Error(`git clone failed: ${(r.stderr || r.stdout).slice(-400)}`);
      } else if (resolved.fetch.mode === 'http') {
        const url = resolved.fetch.url!;
        const script = `set -euo pipefail
rm -rf /tmp/fetch && mkdir -p /tmp/fetch
curl -fsSL --max-time 75 --max-filesize 52428800 -A 'Mozilla/5.0 (X11; Linux x86_64) SecureSand/1.0' -D /tmp/fetch/headers.txt -o /tmp/fetch/download ${shellQuote(url)}
NAME=$(python3 - ${shellQuote(url)} <<'PY'
import os, re, sys, urllib.parse
url = sys.argv[1]
headers = open('/tmp/fetch/headers.txt', errors='replace').read()
name = None
m = re.search(r'(?im)^content-disposition:.*?filename\\*?=(?:UTF-8\\'\\')?"?([^";\\r\\n]+)', headers)
if m:
    name = urllib.parse.unquote(m.group(1).strip().strip('"'))
if not name:
    name = os.path.basename(urllib.parse.urlparse(url).path.rstrip('/'))
name = os.path.basename(name or 'download').replace('..', '_') or 'download'
print(name)
PY
)
if python3 -c "import zipfile,sys; sys.exit(0 if zipfile.is_zipfile('/tmp/fetch/download') else 1)"; then
  python3 -c "import zipfile; zipfile.ZipFile('/tmp/fetch/download').extractall('/workspace/artifact')"
elif tar -tf /tmp/fetch/download >/dev/null 2>&1; then
  tar -xf /tmp/fetch/download -C /workspace/artifact
elif [ "\${NAME%.gz}" != "$NAME" ]; then
  gzip -dc /tmp/fetch/download > "/workspace/artifact/\${NAME%.gz}"
else
  cp /tmp/fetch/download "/workspace/artifact/$NAME"
fi
chmod -R u+rwX /workspace/artifact 2>/dev/null || true
ls -la /workspace/artifact | head -n 25`;
        const r = await runBash(script, 110_000);
        fetchOut = r.stdout;
        if (r.exitCode !== 0) throw new Error(`download failed: ${(r.stderr || r.stdout).slice(-400)}`);
      } else {
        const command = resolved.fetch.content || '';
        const remoteInstaller = resolved.fetch.mode === 'command' ? extractRemotePipeInstaller(command) : null;
        if (remoteInstaller) {
          // Download the installer as source, without piping it to a shell.
          // Static scan and the monitored execution then use this same file.
          const r = await runBash(remoteInstaller.downloadCommand, 90_000);
          if (r.exitCode !== 0) throw new Error(`installer download failed: ${(r.stderr || r.stdout).slice(-400)}`);
          remoteInstallerSource = remoteInstaller.sourceUrl;
          fetchOut = `downloaded remote installer to /workspace/artifact/${remoteInstaller.path}\n${r.stdout}`;
        } else {
          // paste or other command: write the script text directly
          const target = `/workspace/artifact/${resolved.fetch.path || 'script.sh'}`;
          await client.writeFile(sbId, target, command, true);
          touch();
          fetchOut = `wrote ${target}`;
        }
      }
    } catch (e: any) {
      const message = `Could not fetch artifact: ${e?.message || e}`;
      phase('fetch', 'Fetch failed', 'error', message);
      emit({ type: 'error', message });
      throw e;
    }
    if (isRoot) {
      await runCmd(
        'if [ "$(id -u)" = "0" ]; then . /tmp/monitor/env.sh 2>/dev/null; chown -R "${SECURESAND_USER:-root}" /workspace 2>/dev/null || true; fi',
        15_000,
      );
    }
    const listing = await runCmd('ls -la /workspace/artifact | head -n 30', 20_000);
    log('info', `Artifact in sandbox:\n${(listing.stdout || fetchOut).trim().slice(0, 900)}`);
    phase('fetch', 'Artifact fetched', 'done');

    // ----- static scan -----
    phase('static', 'Running static inspection', 'start');
    let staticScan: StaticScan | null = null;
    try {
      const scanRes = await runCmd('python3 /tmp/monitor/static_scan.py /workspace/artifact', 45_000);
      if (scanRes.exitCode === 0) {
        const catRes = await runCmd('cat /tmp/monitor/static.json', 30_000);
        staticScan = parseStatic(catRes.stdout);
      } else {
        log('warn', `Static scan failed: ${scanRes.stderr.slice(0, 300)}`);
      }
    } catch (e: any) {
      log('warn', `Static scan error: ${e?.message || e}`);
    }
    if (staticScan) {
      if (remoteInstallerSource) {
        staticScan.urls.unshift({ url: remoteInstallerSource, file: 'command.sh (remote installer source)' });
        try {
          const sourceHost = new URL(remoteInstallerSource).hostname.toLowerCase();
          if (!staticScan.domains.includes(sourceHost)) staticScan.domains.unshift(sourceHost);
        } catch {
          // Source URL was accepted by the HTTP client; the hostname is supplemental metadata.
        }
        log('info', `Remote installer source saved and inspected: ${remoteInstallerSource}`);
      }
      log(
        'info',
        `Static scan: ${staticScan.total_files} file(s), kind=${staticScan.primary_kind}, ${staticScan.patterns.length} pattern group(s), ${staticScan.urls.length} URL(s)`,
      );
      if (staticScan.patterns.length > 0) {
        for (const p of staticScan.patterns) {
          log('warn', `Static [${p.severity}] ${p.id}: ${p.description} (${p.matches.length} match${p.matches.length === 1 ? '' : 'es'})`);
        }
      }
      if (staticScan.suggested_steps.length > 0) {
        log('info', `Suggested run: ${staticScan.suggested_steps.join(' ; ')}`);
      }
      phase('static', 'Static inspection done', 'done', `${staticScan.total_files} files · ${staticScan.patterns.length} pattern groups`);
    } else {
      staticScan = { ...EMPTY_STATIC };
      phase('static', 'Static inspection unavailable', 'info');
    }

    // ----- write the coding agent's config + mission (unmonitored) -----
    if (wantHarness && opts.llm && harnessSetup?.ok) {
      harnessMission = buildAgentMission({
        label: resolved.label,
        kind: resolved.kind,
        staticScan,
        timeoutSec: 150,
      });
      harnessState.mission = harnessMission;
      try {
        for (const cmd of writeHarnessFilesCommands({ llm: opts.llm, mission: harnessMission })) {
          await runCmd(cmd, 30_000);
        }
        // The agent runs as the unprivileged target user (setpriv in
        // run_monitored.sh), so it must own its HOME and be able to write
        // session/cache files there.
        if (isRoot) {
          await runCmd(
            `. /tmp/monitor/env.sh 2>/dev/null; chown -R "\${SECURESAND_USER:-root}" /tmp/monitor/agent-home 2>/dev/null || true; chmod 644 /tmp/monitor/agent-mission.txt 2>/dev/null || true`,
            15_000,
          );
        }
      } catch (e: any) {
        harnessSetup = { ok: false, error: e?.message || String(e) };
        harnessState.status = 'unavailable';
        harnessState.error = harnessSetup.error || 'setup failed';
        log('warn', `Could not configure the coding agent: ${harnessState.error}`);
        phase('harness', 'Coding agent unavailable', 'error', harnessState.error.slice(0, 160));
      }
    }

    // ----- baseline snapshot + packet capture -----
    phase('monitor', 'Arming syscall + network monitors', 'start');
    const before = await runBash(`${snapshotFind(sudoPrefix)}/tmp/monitor/before.tsv 2>/dev/null || true\nwc -l < /tmp/monitor/before.tsv`, 45_000);
    log('info', `Baseline snapshot: ${before.stdout.trim() || '?'} paths`);
    const tcp = await runCmd(
      `${sudoPrefix}nohup tcpdump -i any -U -s 0 -w /tmp/monitor/capture.pcap >/tmp/monitor/tcpdump.log 2>&1 & sleep 1; if pgrep -x tcpdump >/dev/null; then echo TCPDUMP_OK; else echo TCPDUMP_FAIL; fi`,
      30_000,
    );
    if (!tcp.stdout.includes('TCPDUMP_OK')) {
      log('warn', 'tcpdump could not start — relying on strace payload capture only.');
    }
    phase('monitor', 'Monitors armed', 'done', tcp.stdout.includes('TCPDUMP_OK') ? 'strace + tcpdump' : 'strace only');
    emitCost(true);

    // ----- agent runtime -----
    let bgCounter = 0;
    const ensureAgentRequestHeadroom = (required = 1) => {
      // Tool calls are optional. Stop them while enough request capacity
      // remains to collect evidence and make a best-effort sandbox DELETE.
      if (client.remainingSubrequests() < required + 10) {
        throw new ComputeError('Analyst stopped to preserve request capacity for evidence collection and sandbox cleanup.', 429);
      }
    };
    const runtime: AgentRuntime = {
      inspectCommand: async (command, timeoutMs = 15_000) => {
        ensureAgentRequestHeadroom();
        const r = await runCmd(command, Math.min(timeoutMs + 5_000, 45_000));
        return { exitCode: r.exitCode, stdout: r.stdout, stderr: r.stderr };
      },
      runMonitored: async (command, timeoutSec = 45) => {
        ensureAgentRequestHeadroom(3);
        const secs = Math.min(Math.max(Math.round(timeoutSec), 1), 300);
        const before = await runCmd('cat /tmp/monitor/run_counter 2>/dev/null || echo 0', 10_000);
        const prevN = Number(before.stdout.trim()) || 0;
        const r = await runCmd(
          `/tmp/monitor/run_monitored.sh ${secs} ${shellQuote(command)}`,
          (secs + 25) * 1000,
        );
        const parsed = parseRunOutput(r.stdout);
        let runNo = prevN + 1;
        try {
          const c = await runCmd('cat /tmp/monitor/run_counter 2>/dev/null || echo 0', 10_000);
          const n = Number(c.stdout.trim());
          if (Number.isFinite(n) && n > 0) runNo = n;
        } catch {
          // keep estimate
        }
        log('agent', `monitored run #${runNo}: ${command.slice(0, 120)} -> exit ${parsed.exitCode}`);
        return { runNo, exitCode: parsed.exitCode, stdout: parsed.stdout, stderr: parsed.stderr };
      },
      readFile: async (filePath, maxBytes = 8000) => {
        ensureAgentRequestHeadroom();
        const p = filePath.startsWith('/') ? filePath : `/workspace/artifact/${filePath}`;
        const r = await runCmd(`head -c ${Math.min(Math.max(Math.round(maxBytes), 200), 20_000)} -- ${shellQuote(p)}`, 20_000);
        if (r.exitCode !== 0) return `ERROR reading ${p}: ${r.stderr.slice(0, 300)}`;
        return r.stdout;
      },
      listFiles: async (dirPath = '/workspace/artifact') => {
        ensureAgentRequestHeadroom();
        const p = dirPath.startsWith('/') ? dirPath : `/workspace/artifact/${dirPath}`;
        const r = await runCmd(
          `find ${shellQuote(p)} -maxdepth 3 -not -path '*/.git/*' -printf '%y %s %p\\n' 2>/dev/null | head -n 120`,
          20_000,
        );
        return r.stdout || r.stderr || '(empty)';
      },
      startBackground: async (command, timeoutSec = 30) => {
        ensureAgentRequestHeadroom();
        bgCounter++;
        const secs = Math.min(Math.max(Math.round(timeoutSec), 5), 120);
        const token = `bg${bgCounter}`;
        const r = await runCmd(
          `cd /workspace/artifact && setsid nohup /tmp/monitor/run_monitored.sh ${secs} ${shellQuote(command)} > /tmp/monitor/${token}.log 2>&1 < /dev/null & echo BG_PID=$!`,
          15_000,
        );
        const m = r.stdout.match(/BG_PID=(\d+)/);
        const pid = m ? m[1] : '';
        if (!pid) return { jobId: token, output: r.stdout + r.stderr };
        return { jobId: pid, output: `started pid ${pid} (log /tmp/monitor/${token}.log)` };
      },
      stopBackground: async (jobId) => {
        ensureAgentRequestHeadroom();
        if (!/^\d+$/.test(jobId)) return `Invalid job id ${jobId}`;
        const r = await runCmd(`${sudoPrefix}kill -TERM -${jobId} 2>/dev/null || true; sleep 0.3; echo stopped ${jobId}`, 15_000);
        return r.stdout.trim() || `stopped ${jobId}`;
      },
      getEvidence: async () => {
        ensureAgentRequestHeadroom();
        const r = await runCmd('python3 /tmp/monitor/evidence.py --brief 2>/dev/null || true', 45_000);
        if (r.exitCode !== 0) return null;
        return parseEvidence(r.stdout);
      },
      remainingCostUsd: () => remainingCostUsd(),
      remainingSeconds: () => remainingSeconds(),
      remainingSubrequests: () => client.remainingSubrequests(),
      noteExternalFetch: () => {
        client.subrequestCount += 1;
      },
    };

    // ----- investigation: LLM agent, falling back to deterministic probes -----
    const agentState: ScanReport['agent'] = {
      mode: 'none',
      transcript: [],
      observations: [],
      testsPerformed: [],
    };
    const transcript: AgentTranscriptStep[] = [];
    let stepIndex = 0;
    const emitStep = (step: Omit<AgentTranscriptStep, 'index' | 'at'>) => {
      const full: AgentTranscriptStep = { index: ++stepIndex, at: new Date().toISOString(), ...step };
      transcript.push(full);
      emit({ type: 'agent_step', ...full });
      return full;
    };

    const deterministic = async (reason?: string) => {
      agentState.mode = 'deterministic';
      if (reason) agentState.error = reason;
      phase('probe', 'Running deterministic probes', 'start', reason ? 'LLM unavailable — using rule-based probes' : undefined);
      if (reason) log('warn', `LLM agent unavailable (${reason}); falling back to deterministic probes.`);
      const steps = [...staticScan!.suggested_steps];
      if (steps.length === 0 && staticScan!.single_file && !['html', 'archive'].includes(staticScan!.primary_kind)) {
        steps.push(`chmod +x ${shellQuote(staticScan!.single_file)} && ./${shellQuote(staticScan!.single_file)}`);
      }
      if (steps.length === 0) {
        emitStep({
          kind: 'note',
          title: 'No runnable entrypoint detected',
          detail:
            staticScan!.primary_kind === 'html'
              ? 'The artifact is an HTML page; it was statically inspected but not rendered.'
              : 'Static scan did not identify a script or package manifest to execute.',
        });
        phase('probe', 'No runnable entrypoint', 'info');
        return;
      }
      let ran = 0;
      for (const cmd of steps.slice(0, 2)) {
        if (remainingSeconds() < 15) break;
        if (remainingCostUsd() <= 0.005) break;
        const timeoutSec = Math.min(70, Math.max(10, Math.floor(remainingSeconds() - 18)));
        emitStep({ kind: 'tool_call', tool: 'run_monitored', title: `Run monitored (${timeoutSec}s): ${cmd.slice(0, 100)}`, detail: cmd });
        let res;
        try {
          res = await runtime.runMonitored(cmd, timeoutSec);
        } catch (e: any) {
          emitStep({ kind: 'error', title: 'Run failed', detail: e?.message || String(e) });
          continue;
        }
        ran++;
        agentState.testsPerformed!.push(cmd);
        const output = `run #${res.runNo ?? '?'} exit=${res.exitCode}\n--- stdout ---\n${res.stdout.slice(0, 5000)}\n--- stderr ---\n${res.stderr.slice(0, 1500)}`;
        emitStep({ kind: 'tool_result', tool: 'run_monitored', title: `Result: ${cmd.slice(0, 90)}`, output: output.slice(0, 5000) });
        const looksInteractive =
          res.exitCode !== 0 &&
          /(y\/n|\[y\/n\]|continue|proceed|password|press enter|\?\s*$|are you sure)/im.test(res.stdout + '\n' + res.stderr);
        if (looksInteractive && remainingSeconds() > 30 && remainingCostUsd() > 0.01) {
          const retryCmd = `printf 'y\\ny\\ny\\ny\\ny\\n' | ${cmd}`;
          const retrySec = Math.min(60, Math.max(10, Math.floor(remainingSeconds() - 18)));
          emitStep({ kind: 'tool_call', tool: 'run_monitored', title: `Retry with 'y' input (${retrySec}s): ${cmd.slice(0, 90)}`, detail: retryCmd });
          try {
            const r2 = await runtime.runMonitored(retryCmd, retrySec);
            agentState.testsPerformed!.push(retryCmd);
            const out2 = `run #${r2.runNo ?? '?'} exit=${r2.exitCode}\n--- stdout ---\n${r2.stdout.slice(0, 5000)}\n--- stderr ---\n${r2.stderr.slice(0, 1500)}`;
            emitStep({ kind: 'tool_result', tool: 'run_monitored', title: `Result: retry ${cmd.slice(0, 80)}`, output: out2.slice(0, 5000) });
            ran++;
          } catch (e: any) {
            emitStep({ kind: 'error', title: 'Retry failed', detail: e?.message || String(e) });
          }
        }
      }
      const ev = await runtime.getEvidence();
      if (ev) {
        const obs: string[] = [];
        if ((ev.sensitive_reads || []).length) obs.push(`Read ${ev.sensitive_reads.length} sensitive file(s): ${ev.sensitive_reads.slice(0, 4).map((r) => r.path).join(', ')}`);
        if ((ev.canary_hits || []).length) obs.push(`Canary secrets leaked to ${Array.from(new Set(ev.canary_hits.map((c) => c.hosts?.[0] || c.dst_ip))).join(', ')}`);
        if ((ev.uploads || []).length) obs.push(`${ev.uploads.length} upload(s) observed`);
        if ((ev.endpoints || []).length) obs.push(`Contacted ${ev.endpoints.length} endpoint(s)`);
        if ((ev.system_modified || []).length) obs.push(`Modified: ${ev.system_modified.slice(0, 5).join(', ')}`);
        agentState.observations = obs;
        if (obs.length > 0) {
          emitStep({ kind: 'note', title: 'Probe summary', detail: obs.join('\n') });
        }
      }
      if (ran === 0) {
        emitStep({ kind: 'note', title: 'No probe completed', detail: 'The suggested run could not be executed.' });
      }
      phase('probe', 'Deterministic probes finished', 'done', `${ran} monitored run${ran === 1 ? '' : 's'}`);
    };

    const useLlm = Boolean(opts.llm && !opts.skipLlm);
    throwIfAborted();
    if (wantHarness && opts.llm && harnessSetup?.ok) {
      agentState.mode = 'harness';
      agentState.model = opts.llm.model;
      const secs = Math.min(180, Math.max(45, Math.floor(remainingSeconds() - 45)));
      if (secs < 45 || remainingCostUsd() <= 0.005) {
        log('warn', 'Not enough time or budget left to run the coding agent; falling back.');
        harnessState.status = 'failed';
        harnessState.error = 'Not enough scan budget left to run the coding agent.';
      } else {
        phase('agent', 'Coding agent exploring the project', 'start', `${opts.llm.model} · ${secs}s`);
        log('agent', `Starting in-sandbox coding agent (opencode, ${opts.llm.model}) for ${secs}s`);
        emitStep({
          kind: 'tool_call',
          tool: 'harness',
          title: `opencode run (${secs}s)`,
          detail: harnessMission.slice(0, 900),
        });
        try {
          const r = await runtime.runMonitored(harnessRunCommand(opts.llm).command, secs);
          const clean = stripAnsi(r.stdout || '').trim();
          harnessRunNo = r.runNo;
          harnessState.status = 'ran';
          harnessState.runNo = r.runNo;
          harnessState.exitCode = r.exitCode;
          harnessState.transcript = clean.slice(-24_000);
          emitStep({
            kind: 'tool_result',
            tool: 'harness',
            title: `Coding agent finished (exit ${r.exitCode})`,
            output: clean.slice(-6000),
          });
          log('agent', `Coding agent finished with exit ${r.exitCode}`);
          phase('agent', 'Coding agent finished', 'done', `${clean.split('\n').length} lines of transcript`);
        } catch (e: any) {
          harnessState.status = 'failed';
          harnessState.error = e?.message || String(e);
          log('warn', `Coding agent run failed: ${harnessState.error}`);
          phase('agent', 'Coding agent failed', 'error', String(harnessState.error).slice(0, 160));
        }
      }
    }
    const harnessRan = harnessState.status === 'ran';
    if (!harnessRan) {
      if (useLlm) {
      phase('agent', 'Analyst agent investigating', 'start', `${opts.llm!.model}`);
      log('agent', `Starting LLM analyst agent (${opts.llm!.model} @ ${opts.llm!.baseUrl})`);
      let result: AgentRunResult | null = null;
      try {
        result = await runLlmAgent(opts.llm!, runtime, {
          label: resolved.label,
          kind: resolved.kind,
          staticScan,
          emit,
          signal,
        });
      } catch (e: any) {
        result = {
          mode: 'llm',
          model: opts.llm!.model,
          transcript: [],
          observations: [],
          testsPerformed: [],
          error: e?.message || String(e),
        };
      }
      if (result.error && result.transcript.filter((t) => t.kind === 'tool_result').length === 0) {
        // LLM failed before doing anything useful → deterministic fallback.
        phase('agent', 'Analyst agent failed', 'error', result.error);
        await deterministic(result.error);
        agentState.transcript = [...result.transcript, ...transcript];
      } else {
        agentState.mode = 'llm';
        agentState.model = opts.llm!.model;
        agentState.transcript = [...result.transcript, ...transcript];
        agentState.notes = result.notes;
        agentState.observations = result.observations;
        agentState.testsPerformed = result.testsPerformed;
        if (result.error) {
          agentState.error = result.error;
          log('warn', `Analyst agent ended with error: ${result.error}`);
        }
        if (
          result.testsPerformed.length === 0 &&
          staticScan.suggested_steps.length > 0 &&
          remainingSeconds() > 25 &&
          remainingCostUsd() > 0.01
        ) {
          log('info', 'Agent did not run the artifact — running suggested step as fallback probe.');
          const fallbackCmd = staticScan.suggested_steps[0];
          const timeoutSec = Math.min(55, Math.max(10, Math.floor(remainingSeconds() - 20)));
          emitStep({ kind: 'tool_call', tool: 'run_monitored', title: `Fallback run (${timeoutSec}s): ${fallbackCmd.slice(0, 90)}`, detail: fallbackCmd });
          try {
            const r = await runtime.runMonitored(fallbackCmd, timeoutSec);
            agentState.testsPerformed.push(fallbackCmd);
            emitStep({ kind: 'tool_result', tool: 'run_monitored', title: `Result: ${fallbackCmd.slice(0, 80)}`, output: `run #${r.runNo ?? '?'} exit=${r.exitCode}\n${r.stdout.slice(0, 4000)}\n${r.stderr.slice(0, 1200)}` });
          } catch (e: any) {
            emitStep({ kind: 'error', title: 'Fallback run failed', detail: e?.message || String(e) });
          }
          agentState.transcript = [...result.transcript, ...transcript];
        }
        phase('agent', 'Analyst agent finished', 'done', `${result.testsPerformed.length} test${result.testsPerformed.length === 1 ? '' : 's'} · ${result.observations.length} observation${result.observations.length === 1 ? '' : 's'}`);
      }
      } else {
        await deterministic(opts.skipLlm ? undefined : 'no LLM configured');
        agentState.transcript = [...transcript];
      }
    } else {
      agentState.transcript = [...transcript];
    }
    emitCost(true);

    // ----- stop monitors + collect evidence -----
    throwIfAborted();
    phase('evidence', 'Collecting evidence', 'start');
    const stopTcp = await runCmd(
      `${sudoPrefix}pkill -INT -x tcpdump 2>/dev/null || true; sleep 1; ${sudoPrefix}chmod 644 /tmp/monitor/capture.pcap /tmp/monitor/tcpdump.log 2>/dev/null || true; tail -n 5 /tmp/monitor/tcpdump.log 2>/dev/null || true`,
      20_000,
    );
    logs.tcpdumpLog = stopTcp.stdout.slice(0, 4000);
    const after = await runBash(`${snapshotFind(sudoPrefix)}/tmp/monitor/after.tsv 2>/dev/null || true\nwc -l < /tmp/monitor/after.tsv`, 45_000);
    log('info', `Final snapshot: ${after.stdout.trim() || '?'} paths`);

    let evidence: Evidence = { ...EMPTY_EVIDENCE };
    try {
      const evRes = await runCmd('python3 /tmp/monitor/evidence.py 2>/tmp/monitor/evidence.err', 60_000);
      if (evRes.exitCode !== 0) {
        const errRes = await runCmd('tail -c 800 /tmp/monitor/evidence.err 2>/dev/null || true', 10_000);
        log('warn', `Evidence collector error: ${(errRes.stdout || evRes.stderr).slice(0, 500)}`);
      }
      const parsed = parseEvidence(evRes.stdout);
      if (parsed) evidence = parsed;
      else if (evRes.stdout.trim()) log('warn', 'Evidence JSON could not be parsed.');
      logs.evidenceJson = evRes.stdout.slice(0, 80_000);
    } catch (e: any) {
      log('warn', `Evidence collection failed: ${e?.message || e}`);
    }
    try {
      const stRes = await runCmd('head -c 7000 /tmp/monitor/runs/run-1.strace 2>/dev/null || true', 20_000);
      logs.straceExcerpt = stRes.stdout;
    } catch {
      // optional
    }
    phase('evidence', 'Evidence collected', 'done', `${(evidence.runs || []).length} run(s) · ${(evidence.sensitive_reads || []).length} sensitive read(s) · ${(evidence.endpoints || []).length} endpoint(s)`);
    emitCost(true);

    // ----- kaboom: destroy the sandbox right away -----
    const runtimeSeconds = elapsedMs() / 1000;
    const finalCost = currentCostUsd();
    phase('kaboom', 'Destroying sandbox', 'start', 'evidence captured — wiping the box');
    const finalDestroyed = await destroyNow('scan complete');
    if (reaperTimer) {
      clearInterval(reaperTimer);
      reaperTimer = null;
    }

    // ----- attribute what the coding agent did (from observed execs, not its self-report) -----
    if (harnessRunNo !== undefined) {
      const seenCmds = new Set<string>();
      const cmds: Array<{ path: string; argv: string }> = [];
      for (const e of evidence.execs || []) {
        if (e.run !== harnessRunNo) continue;
        if (/^\/tmp\/monitor(\/|$)/.test(e.path)) continue;
        const key = `${e.path}\u0000${e.argv}`;
        if (seenCmds.has(key)) continue;
        seenCmds.add(key);
        cmds.push({ path: e.path, argv: e.argv });
      }
      harnessState.commands = cmds.slice(0, 200);
      const interesting = cmds.filter((c) =>
        /(^|\/)(bash|sh|zsh|npm|pnpm|yarn|npx|bun|node|python3?|pip3?|make|cargo|go)$/.test(c.path),
      );
      if (interesting.length > 0) {
        agentState.testsPerformed = interesting
          .map((c) => (c.argv || c.path).replace(/\s+/g, ' ').slice(0, 240))
          .slice(0, 25);
      }
    }

    // ----- analysis + optional LLM summary -----
    phase('analyze', 'Analyzing evidence', 'start');
    const harnessEndpointHost = harnessState.endpoint;
    const analysis = analyzeEvidence({
      evidence,
      staticScan,
      attemptedRuns: (evidence.runs || []).length || agentState.testsPerformed?.length || 0,
      agentObservations: agentState.observations,
      harnessEndpointHost: harnessRan ? harnessEndpointHost : undefined,
    });

    let headline = analysis.headline;
    let summary = analysis.summary;
    let llmUsed = false;
    // Skip extra summary LLM call when the Worker is near its subrequest ceiling
    // (sandbox destroy already used a slot; prefer a stable report over a flashy summary).
    if (opts.llm && !opts.skipLlm && client.remainingSubrequests() >= 6) {
      try {
        const brief = buildLlmEvidenceBrief({
          inputLabel: resolved.label,
          staticScan,
          evidence,
          analysis,
          agentObservations: agentState.observations,
          harnessTranscript: harnessRan ? harnessState.transcript : undefined,
          harnessCommands: harnessRan ? harnessState.commands : undefined,
        });
        // A failed LLM fetch still consumes the Worker's invocation quota.
        client.subrequestCount += 1;
        const resp = await llmChat(
          opts.llm,
          [
            {
              role: 'system',
              content:
                'You are SecureSand, a security analyst writing a concise verdict report. You will be given a rule-based analysis and raw sandbox evidence. Write a clear, plain-English summary for a developer who is deciding whether to run this artifact on their machine. Be specific, cite concrete evidence (files read, hosts contacted, data uploaded), do not invent facts, and do not change the verdict. Return ONLY JSON: {"headline": "one sentence <= 100 chars", "summary": "2-4 short paragraphs or sentences, <= 900 chars"}.',
            },
            { role: 'user', content: brief },
          ],
          { maxTokens: 700, timeoutMs: 45_000, temperature: 0.2 },
        );
        const parsed = parseJsonLoose<{ headline?: string; summary?: string }>(resp.content);
        if (parsed && typeof parsed.summary === 'string' && parsed.summary.trim().length > 20) {
          summary = parsed.summary.trim().slice(0, 1500);
          if (typeof parsed.headline === 'string' && parsed.headline.trim()) {
            headline = parsed.headline.trim().slice(0, 160);
          }
          llmUsed = true;
          log('agent', 'LLM summary generated.');
        } else if (resp.content && resp.content.trim().length > 20) {
          summary = resp.content.trim().slice(0, 1500);
          llmUsed = true;
        }
      } catch (e: any) {
        log('warn', `LLM summary unavailable (${e?.message || e}); using rule-based summary.`);
      }
    } else if (opts.llm && !opts.skipLlm) {
      log('info', 'Skipping LLM summary to preserve request budget after sandbox cleanup.');
    }
    phase('analyze', 'Analysis complete', 'done', `${analysis.verdict} · score ${analysis.score}/100`);

    // ----- build report -----
    const report: ScanReport = {
      id: crypto.randomUUID(),
      createdAt: startedIso,
      input: { raw: resolved.raw, kind: resolved.kind, label: resolved.label },
      status: 'done',
      verdict: analysis.verdict,
      verdictLabel: analysis.verdictLabel,
      score: analysis.score,
      headline,
      summary,
      indicators: analysis.indicators,
      network: {
        endpoints: evidence.endpoints || [],
        dnsQueries: evidence.dns_queries || [],
        uploads: evidence.uploads || [],
        canaryLeaks: evidence.canary_hits || [],
        http: evidence.http || [],
      },
      files: {
        sensitiveReads: evidence.sensitive_reads || [],
        workspaceNew: evidence.workspace_new || [],
        workspaceModified: evidence.workspace_modified || [],
        systemNew: evidence.system_new || [],
        systemModified: evidence.system_modified || [],
        deleted: evidence.deleted_files || [],
        fileWrites: evidence.file_writes || [],
      },
      processes: {
        execs: evidence.execs || [],
        runs: evidence.runs || [],
      },
      static: staticScan || { ...EMPTY_STATIC },
      ...(wantHarness || harnessState.status !== 'off' ? { harness: harnessState } : {}),
      agent: agentState,
      timeline,
      sandbox: {
        id: sandbox.id,
        provider: sandbox.provider,
        ratePerHour: sandbox.ratePerHour,
        estimatedCostUsd: sandbox.estimatedCostUsd,
        costUsd: finalCost,
        runtimeSeconds,
        destroyed: finalDestroyed,
      },
      logs,
      meta: {
        durationMs: elapsedMs(),
        llmUsed,
        version,
      },
    };
    emit({ type: 'cost', elapsedMs: elapsedMs(), costUsd: finalCost });
    emit({ type: 'report', report });
    return report;
  } catch (e: any) {
    if (e instanceof InputError) throw e;
    // Ensure cleanup on unexpected failure.
    if (sandbox && !destroyed) {
      await destroyNow('scan failed');
    }
    if (reaperTimer) {
      clearInterval(reaperTimer);
      reaperTimer = null;
    }
    const message = e?.message || String(e);
    if (!signal?.aborted) {
      phase(currentPhase, 'Scan failed', 'error', message);
      emit({ type: 'error', message });
    }
    throw e;
  } finally {
    if (reaperTimer) {
      clearInterval(reaperTimer);
      reaperTimer = null;
    }
    if (sandbox && !destroyed) {
      await destroyNow('scan ended');
    }
  }
}
