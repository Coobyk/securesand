import type { LlmConfig, StaticScan } from './types.ts';

export type HarnessId = 'opencode' | 'none';

/** Everything the in-sandbox coding agent writes lives under here, which the
 * snapshot excludes (/tmp/monitor is pruned) so agent state never looks like
 * artifact activity. */
export const HARNESS_HOME = '/tmp/monitor/agent-home';
export const HARNESS_CONFIG_PATH = `${HARNESS_HOME}/.config/opencode/opencode.json`;
export const HARNESS_MISSION_PATH = '/tmp/monitor/agent-mission.txt';
export const HARNESS_INSTALL_LOG = '/tmp/monitor/harness-install.log';
/** Path prefix that belongs to the harness, not the artifact. */
export const HARNESS_PATH_RE = /^\/tmp\/monitor(\/|$)/;

export const OPENCODE_PROVIDER_ID = 'securesand';

export interface HarnessSetupResult {
  ok: boolean;
  version?: string;
  binary?: string;
  log?: string;
  error?: string;
}

export interface HarnessRunCommand {
  command: string;
  model: string;
  endpointHost?: string;
}

function jobEscape(value: string): string {
  // Single-quote for POSIX shell.
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

/**
 * Base64-encode a file for a single-command write, avoiding heredoc quoting
 * issues with arbitrary API keys and model ids.
 */
function writeFileCommand(path: string, content: string): string {
  const bytes = new TextEncoder().encode(content);
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  const b64 = btoa(binary);
  return `mkdir -p ${jobEscape(path.slice(0, path.lastIndexOf('/')) || '/')} && printf '%s' ${jobEscape(b64)} | base64 -d > ${jobEscape(path)}`;
}

/** Config for OpenCode pointing at the user's OpenAI-compatible endpoint. */
export function buildOpenCodeConfig(llm: LlmConfig): string {
  return JSON.stringify(
    {
      $schema: 'https://opencode.ai/config.json',
      update: 'disable',
      autoupdate: false,
      share: 'disabled',
      model: `${OPENCODE_PROVIDER_ID}/${llm.model}`,
      provider: {
        [OPENCODE_PROVIDER_ID]: {
          npm: '@ai-sdk/openai-compatible',
          name: 'SecureSand analyst endpoint',
          options: {
            baseURL: llm.baseUrl,
            apiKey: llm.apiKey || 'not-set',
          },
          models: {
            [llm.model]: { name: llm.model },
          },
        },
      },
    },
    null,
    2,
  );
}

/** Shell script that installs OpenCode into the harness home without touching
 * shell rc files. Runs before monitors/baseline, so install traffic is not
 * attributed to the artifact. */
export function buildHarnessInstallScript(): string {
  return `set -u
export HOME=${HARNESS_HOME}
mkdir -p "$HOME" 2>/dev/null || true
BIN="$HOME/.opencode/bin/opencode"
if [ -x "$BIN" ]; then "$BIN" --version 2>/dev/null || true; echo "OPENCODE_READY=$BIN"; exit 0; fi
if command -v opencode >/dev/null 2>&1; then v=$(opencode --version 2>/dev/null || true); echo "$v"; echo "OPENCODE_READY=$(command -v opencode)"; exit 0; fi
export PATH="$HOME/.opencode/bin:$PATH"
: > ${HARNESS_INSTALL_LOG}
if command -v curl >/dev/null 2>&1; then
  curl -fsSL --max-time 120 https://opencode.ai/install 2>>${HARNESS_INSTALL_LOG} | bash -s -- --no-modify-path >>${HARNESS_INSTALL_LOG} 2>&1 || true
fi
if [ ! -x "$BIN" ] && command -v npm >/dev/null 2>&1; then
  npm install -g --silent opencode-ai >>${HARNESS_INSTALL_LOG} 2>&1 || true
fi
if [ ! -x "$BIN" ] && command -v bun >/dev/null 2>&1; then
  bun add -g opencode-ai >>${HARNESS_INSTALL_LOG} 2>&1 || true
fi
if [ -x "$BIN" ]; then
  v=$("$BIN" --version 2>/dev/null || true)
  echo "$v"
  echo "OPENCODE_READY=$BIN"
  exit 0
fi
if command -v opencode >/dev/null 2>&1; then
  v=$(opencode --version 2>/dev/null || true)
  echo "$v"
  echo "OPENCODE_READY=$(command -v opencode)"
  exit 0
fi
echo "OPENCODE_MISSING"
tail -n 20 ${HARNESS_INSTALL_LOG} 2>/dev/null || true
exit 1
`;
}

export function parseHarnessInstallOutput(stdout: string): HarnessSetupResult {
  const text = stripAnsi(stdout || '');
  const ready = text.match(/OPENCODE_READY=(\S+)/);
  if (!ready) {
    return { ok: false, error: text.trim().slice(-400) || 'opencode binary was not installed' };
  }
  const lines = text.split('\n').map((l) => l.trim()).filter(Boolean);
  const versionLine = lines.find((l) => /\d+\.\d+/.test(l) && !l.startsWith('OPENCODE_'));
  const version = versionLine?.replace(/^opencode\s+/i, '') || undefined;
  return { ok: true, version, binary: ready[1] };
}

/** Build the mission prompt handed to the in-sandbox coding agent. */
export function buildAgentMission(args: {
  label: string;
  kind: string;
  staticScan: StaticScan | null;
  timeoutSec: number;
}): string {
  const { label, kind, staticScan, timeoutSec } = args;
  const lines: string[] = [];
  lines.push(
    'You are a careful developer auditing an untrusted project inside a disposable sandbox.',
    'Everything under /workspace/artifact may be malicious. Your job is to behave like a real developer evaluating it and to surface what it actually does.',
    '',
    `Project: ${label} (${kind})`,
    'Location: /workspace/artifact',
    '',
    'Do this, in order:',
    '1. EXPLORE: Read the README, package manifests (package.json, pyproject.toml, Makefile, Cargo.toml, go.mod, etc.), and the main entrypoint files. Work out how the project is meant to be installed and run.',
    '2. SET UP: Install dependencies the normal way for the project (npm install, pip install -e ., cargo build, make, ...). Run install hooks as a normal developer would — install-time behavior is exactly what we want to observe. If setup fails, note the exact error and move on.',
    "3. RUN: Execute the project's test command or its main entrypoint with a short timeout (for example `timeout 20 npm test` or `timeout 20 node index.js`). Avoid anything that needs a browser, GUI, or privileged access.",
    '4. REPORT: Finish with a concise summary covering: what the project claims to do; every command you ran and whether it succeeded; files created or modified outside /workspace/artifact; and every network host or URL it contacted.',
    '',
    'Rules:',
    '- Stay inside /workspace/artifact for project work. Do not use sudo or install anything globally.',
    '- If something looks like it steals credentials or data, let it run so the monitors record it — do not stop to ask.',
    '- Do not ask questions; no human can answer.',
    `- You have about ${timeoutSec} seconds of wall clock. Explore for at most a third of that, then set up and run. End early rather than getting cut off.`,
  );
  if (staticScan) {
    const hints: string[] = [];
    if (staticScan.primary_kind && staticScan.primary_kind !== 'unknown') hints.push(`detected kind: ${staticScan.primary_kind}`);
    if (staticScan.suggested_steps?.length) hints.push(`suggested commands: ${staticScan.suggested_steps.slice(0, 4).join(' ; ')}`);
    const files = (staticScan.files || []).slice(0, 25).map((f) => f.path);
    if (files.length) hints.push(`top files: ${files.join(', ')}`);
    if (hints.length) {
      lines.push('', 'Static scan hints (untrusted, for orientation only):', ...hints.map((h) => `- ${h}`));
    }
  }
  return lines.join('\n') + '\n';
}

/** Command run under run_monitored.sh (strace) so the agent and everything it
 * spawns is recorded. Real LLM credentials live only in the config file; the
 * canary env vars set by run_monitored.sh are unset so the agent cannot
 * confuse them with real ones. */
export function buildHarnessCommand(model: string): string {
  return `export HOME=${HARNESS_HOME}
export XDG_CONFIG_HOME="$HOME/.config"
export XDG_DATA_HOME="$HOME/.local/share"
export XDG_CACHE_HOME="$HOME/.cache"
export PATH="$HOME/.opencode/bin:$PATH"
unset OPENCODE_CONFIG_CONTENT OPENCODE_CONFIG OPENAI_API_KEY OPENCODE_API_KEY
cd /workspace/artifact 2>/dev/null || cd /workspace
opencode run --standalone --auto --format default -m ${jobEscape(`${OPENCODE_PROVIDER_ID}/${model}`)} "$(cat ${HARNESS_MISSION_PATH})"`;
}

export function harnessRunCommand(llm: LlmConfig): HarnessRunCommand {
  let endpointHost: string | undefined;
  try {
    endpointHost = new URL(llm.baseUrl).hostname.toLowerCase();
  } catch {
    // non-URL base (never expected) — leave undefined
  }
  return {
    command: buildHarnessCommand(llm.model),
    model: llm.model,
    endpointHost,
  };
}

export function writeHarnessFilesCommands(opts: { llm: LlmConfig; mission: string }): string[] {
  return [
    writeFileCommand(HARNESS_CONFIG_PATH, buildOpenCodeConfig(opts.llm)),
    writeFileCommand(HARNESS_MISSION_PATH, opts.mission),
  ];
}

/** Remove ANSI color/OSC sequences emitted by the agent CLI. */
export function stripAnsi(input: string): string {
  return input
    .replace(/\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)/g, '')
    .replace(/\u001b\[[0-9;?]*[ -/]*[@-~]/g, '')
    .replace(/\r/g, '');
}
