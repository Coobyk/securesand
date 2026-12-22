import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildAgentMission,
  buildHarnessCommand,
  buildHarnessInstallScript,
  buildOpenCodeConfig,
  harnessRunCommand,
  parseHarnessInstallOutput,
  stripAnsi,
  HARNESS_CONFIG_PATH,
  HARNESS_HOME,
  HARNESS_MISSION_PATH,
} from '../src/harness.ts';
import type { LlmConfig, StaticScan } from '../src/types.ts';

const LLM: LlmConfig = {
  provider: 'custom',
  baseUrl: 'https://api.example.test/v1',
  model: 'test-model',
  apiKey: 'sk-test-secret',
};

test('opencode config points at the user endpoint with a non-colliding provider id', () => {
  const cfg = JSON.parse(buildOpenCodeConfig(LLM));
  assert.equal(cfg.model, 'securesand/test-model');
  const provider = cfg.provider.securesand;
  assert.equal(provider.npm, '@ai-sdk/openai-compatible');
  assert.equal(provider.options.baseURL, LLM.baseUrl);
  assert.equal(provider.options.apiKey, LLM.apiKey);
  assert.ok(provider.models['test-model']);
  assert.equal(cfg.share, 'disabled');
  assert.equal(cfg.autoupdate, false);
});

test('model ids containing a slash still resolve under the securesand provider', () => {
  const cfg = JSON.parse(buildOpenCodeConfig({ ...LLM, model: 'openai/gpt-oss-120b' }));
  assert.equal(cfg.model, 'securesand/openai/gpt-oss-120b');
  assert.ok(cfg.provider.securesand.models['openai/gpt-oss-120b']);
});

test('harness paths all live under /tmp/monitor so snapshots ignore them', () => {
  assert.ok(HARNESS_HOME.startsWith('/tmp/monitor/'));
  assert.ok(HARNESS_CONFIG_PATH.startsWith('/tmp/monitor/'));
  assert.ok(HARNESS_MISSION_PATH.startsWith('/tmp/monitor/'));
});

test('install script avoids modifying shell rc files and sets no path pollution', () => {
  const script = buildHarnessInstallScript();
  assert.match(script, /opencode\.ai\/install/);
  assert.match(script, /--no-modify-path/);
  assert.match(script, /OPENCODE_READY=/);
  assert.match(script, new RegExp(HARNESS_HOME.replace(/\//g, '\\/')));
});

test('parseHarnessInstallOutput extracts version and binary', () => {
  const ok = parseHarnessInstallOutput('\u001b[0m2.6.7\nOPENCODE_READY=/tmp/monitor/agent-home/.opencode/bin/opencode\n');
  assert.equal(ok.ok, true);
  assert.equal(ok.version, '2.6.7');
  assert.equal(ok.binary, '/tmp/monitor/agent-home/.opencode/bin/opencode');

  const bad = parseHarnessInstallOutput('curl: (6) Could not resolve host\n');
  assert.equal(bad.ok, false);
  assert.match(bad.error || '', /Could not resolve host/);
});

test('harness command strips canary env and uses the configured model', () => {
  const cmd = buildHarnessCommand('test-model');
  assert.match(cmd, /unset .*OPENAI_API_KEY/);
  assert.match(cmd, /unset .*OPENCODE_CONFIG_CONTENT/);
  assert.match(cmd, /opencode run --standalone --auto --format default -m 'securesand\/test-model'/);
  assert.match(cmd, /cd \/workspace\/artifact/);
  assert.match(cmd, new RegExp(HARNESS_MISSION_PATH.replace(/\//g, '\\/')));
  const run = harnessRunCommand(LLM);
  assert.equal(run.endpointHost, 'api.example.test');
});

test('mission prompt includes project label, budget, and static hints', () => {
  const staticScan: StaticScan = {
    total_files: 1,
    total_bytes: 10,
    files: [{ path: 'package.json', size: 10, kind: 'json', lines: 1 }],
    previews: {},
    readme: '',
    patterns: [],
    urls: [],
    domains: [],
    primary_kind: 'node',
    suggested_steps: ['npm install', 'npm test'],
    single_file: null,
  };
  const mission = buildAgentMission({
    label: 'GitHub repo acme/widget',
    kind: 'repo',
    staticScan,
    timeoutSec: 150,
  });
  assert.match(mission, /GitHub repo acme\/widget/);
  assert.match(mission, /150 seconds/);
  assert.match(mission, /npm install/);
  assert.match(mission, /package\.json/);
  assert.match(mission, /\/workspace\/artifact/);
});

test('stripAnsi removes color codes and carriage returns', () => {
  const cleaned = stripAnsi('\u001b[91m\u001b[1mError:\u001b[0m nope\r\n');
  assert.equal(cleaned, 'Error: nope\n');
});
