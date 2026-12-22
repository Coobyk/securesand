#!/usr/bin/env node
import { readFile } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { APP_VERSION, runScan } from '../src/scan.ts';
import { llmFromEnv } from '../src/llm.ts';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function commitId() {
  if (process.env.SECURESAND_COMMIT) return process.env.SECURESAND_COMMIT;
  try {
    return execFileSync('git', ['rev-parse', '--short', 'HEAD'], { cwd: ROOT, encoding: 'utf8' }).trim();
  } catch {
    return 'local';
  }
}

function printHelp() {
  console.log(`SecureSand v${APP_VERSION}

Usage:
  securesand <url|owner/repo|command|script>
  securesand --json <url|owner/repo|command|script>
  securesand --agent <url|owner/repo|command|script>
  securesand --version

Requires COMPUTE_API_KEY. Optional LLM settings: LLM_BASE_URL, LLM_MODEL, LLM_API_KEY.
--agent installs an OpenCode coding agent inside the sandbox and lets it explore
and run the project (requires an LLM).`);
}

const args = process.argv.slice(2);
if (args.includes('--help') || args.includes('-h')) {
  printHelp();
  process.exit(0);
}
if (args.includes('--version') || args.includes('-v')) {
  console.log(`SecureSand v${APP_VERSION} (${commitId()})`);
  process.exit(0);
}

const jsonOutput = args.includes('--json');
const harnessAgent = args.includes('--agent');
const input = args.filter((arg) => arg !== '--json' && arg !== '--agent').join(' ').trim();
if (!input) {
  printHelp();
  process.exit(2);
}

const scriptNames = ['decoys.sh', 'run_monitored.sh', 'evidence.py', 'static_scan.py'];
const scripts = Object.fromEntries(
  await Promise.all(scriptNames.map(async (name) => [name, await readFile(path.join(ROOT, 'sandbox', name), 'utf8')])),
);
const abort = new AbortController();
process.once('SIGINT', () => abort.abort());

try {
  const report = await runScan({
    input,
    computeApiKey: process.env.COMPUTE_API_KEY || '',
    computeBaseUrl: process.env.SECURESAND_COMPUTE_API_URL || process.env.COMPUTE_API_URL,
    llm: llmFromEnv(),
    harness: harnessAgent ? 'opencode' : 'off',
    scripts,
    signal: abort.signal,
    emit(event) {
      if (event.type === 'phase' && (event.status === 'start' || event.status === 'error')) {
        console.error(`[${event.status === 'error' ? '!' : '…'}] ${event.title}${event.detail ? ` — ${event.detail}` : ''}`);
      } else if (event.type === 'log' && (event.level === 'warn' || event.level === 'error')) {
        console.error(`[${event.level}] ${event.message}`);
      }
    },
  });
  if (jsonOutput) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`${report.verdictLabel}: ${report.headline}`);
    console.log(`Score: ${report.score}/100`);
    if (report.summary) console.log(`\n${report.summary}`);
  }
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
}
