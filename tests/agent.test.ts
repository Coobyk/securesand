import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { runLlmAgent, type AgentRuntime } from '../src/agent.ts';
import type { Evidence, LlmConfig, ScanEvent } from '../src/types.ts';

function startMockLlm(responses: Array<(body: any) => any>) {
  let call = 0;
  const requests: any[] = [];
  const server = http.createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
    requests.push(body);
    const idx = Math.min(call++, responses.length - 1);
    const payload = responses[idx](body);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(payload));
  });
  return new Promise<{ url: string; close: () => Promise<void>; requests: any[] }>((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address() as any;
      resolve({
        url: `http://127.0.0.1:${addr.port}/v1`,
        close: () => new Promise((r) => server.close(() => r())),
        requests,
      });
    });
  });
}

function toolCall(id: string, name: string, args: Record<string, unknown>) {
  return {
    choices: [
      {
        message: {
          role: 'assistant',
          content: null,
          tool_calls: [{ id, type: 'function', function: { name, arguments: JSON.stringify(args) } }],
        },
      },
    ],
  };
}

function evidenceFixture(): Evidence {
  return {
    runs: [{ n: 1, command: 'bash install.sh', exit_code: 0, stdout: 'done' }],
    sensitive_reads: [{ path: '/home/uno/.ssh/id_rsa', reason: 'SSH keys', success: true, run: 1 }],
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
}

test('runLlmAgent executes tool calls and finish', async () => {
  const mock = await startMockLlm([
    () => toolCall('c1', 'run_monitored', { command: 'bash install.sh', timeout_sec: 30 }),
    () => toolCall('c2', 'get_evidence', {}),
    () =>
      toolCall('c3', 'finish', {
        notes: 'The installer reads the SSH key and uploads it.',
        observations: ['Read ~/.ssh/id_rsa', 'Uploaded data to httpbin.org'],
        tests_performed: ['bash install.sh'],
      }),
  ]);
  try {
    const calls: string[] = [];
    const runtime: AgentRuntime = {
      inspectCommand: async () => ({ exitCode: 0, stdout: '', stderr: '' }),
      runMonitored: async (command) => {
        calls.push(command);
        return { runNo: 1, exitCode: 0, stdout: 'done\n', stderr: '' };
      },
      readFile: async () => '',
      listFiles: async () => '',
      startBackground: async () => ({ jobId: '1' }),
      stopBackground: async () => 'stopped',
      getEvidence: async () => evidenceFixture(),
      remainingCostUsd: () => 0.09,
      remainingSeconds: () => 200,
    };
    const events: ScanEvent[] = [];
    const cfg: LlmConfig = { baseUrl: mock.url, model: 'test-model', apiKey: 'sk-test' };
    const result = await runLlmAgent(cfg, runtime, {
      label: 'Pasted shell script',
      kind: 'script',
      staticScan: null,
      emit: (ev) => events.push(ev),
    });
    assert.equal(result.mode, 'llm');
    assert.equal(result.error, undefined);
    assert.equal(result.model, 'test-model');
    assert.deepEqual(calls, ['bash install.sh']);
    assert.deepEqual(result.testsPerformed, ['bash install.sh']);
    assert.deepEqual(result.observations, ['Read ~/.ssh/id_rsa', 'Uploaded data to httpbin.org']);
    assert.match(result.notes || '', /SSH key/);
    assert.ok(result.transcript.some((s) => s.kind === 'tool_call' && s.tool === 'run_monitored'));
    assert.ok(result.transcript.some((s) => s.kind === 'tool_result' && (s.output || '').includes('run #1')));
    assert.ok(events.some((e) => e.type === 'agent_step' && e.tool === 'finish'));
    // Tool definitions were sent to the LLM.
    assert.ok(Array.isArray(mock.requests[0].tools));
    assert.ok(mock.requests[0].tools.some((t: any) => t.function.name === 'run_monitored'));
    // Tool result message was appended before the next LLM call.
    const second = mock.requests[1].messages;
    assert.ok(second.some((m: any) => m.role === 'tool' && m.tool_call_id === 'c1'));
  } finally {
    await mock.close();
  }
});

test('runLlmAgent reports LLM errors gracefully', async () => {
  const server = http.createServer((req, res) => {
    res.writeHead(429, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: { message: 'FreeUsageLimitError' } }));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as any).port;
  try {
    const runtime: AgentRuntime = {
      inspectCommand: async () => ({ exitCode: 0, stdout: '', stderr: '' }),
      runMonitored: async () => ({ exitCode: 0, stdout: '', stderr: '' }),
      readFile: async () => '',
      listFiles: async () => '',
      startBackground: async () => ({ jobId: '1' }),
      stopBackground: async () => '',
      getEvidence: async () => null,
      remainingCostUsd: () => 0.09,
      remainingSeconds: () => 200,
    };
    const events: ScanEvent[] = [];
    const result = await runLlmAgent(
      { baseUrl: `http://127.0.0.1:${port}/v1`, model: 'free-model' },
      runtime,
      { label: 'x', kind: 'command', staticScan: null, emit: (ev) => events.push(ev) },
    );
    assert.equal(result.mode, 'llm');
    assert.ok(result.error);
    assert.match(result.error || '', /429|FreeUsageLimitError/);
    assert.ok(result.transcript.some((s) => s.kind === 'error'));
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
