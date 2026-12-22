import decoysScript from '../sandbox/decoys.sh';
import runMonitoredScript from '../sandbox/run_monitored.sh';
import evidenceScript from '../sandbox/evidence.py';
import staticScanScript from '../sandbox/static_scan.py';
import { APP_VERSION, runScan } from './scan.ts';
import { resolveInput, InputError } from './input.ts';
import { ComputeClient } from './compute.ts';
import { LLM_PRESETS, llmChat, llmFromEnv, normalizeLlmConfig } from './llm.ts';
import { envGet } from './env.ts';
import type { LlmConfig, ScanEvent } from './types.ts';

const SANDBOX_SCRIPTS: Record<string, string> = {
  'decoys.sh': decoysScript,
  'run_monitored.sh': runMonitoredScript,
  'evidence.py': evidenceScript,
  'static_scan.py': staticScanScript,
};

interface Fetcher {
  fetch(input: Request): Promise<Response>;
}

interface Env {
  ASSETS?: Fetcher;
  SECURESAND_COMMIT?: string;
}

interface ExecutionContext {
  waitUntil(promise: Promise<unknown>): void;
}

const SECURITY_HEADERS: Record<string, string> = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
};

function json(status: number, body: unknown, extra: Record<string, string> = {}): Response {
  const text = JSON.stringify(body);
  return new Response(text, {
    status,
    headers: {
      ...SECURITY_HEADERS,
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...extra,
    },
  });
}

async function readJsonBody(request: Request, limit = 350_000): Promise<any> {
  const declared = Number(request.headers.get('content-length') || '0');
  if (declared > limit) {
    const err: any = new Error('Request body too large');
    err.status = 413;
    throw err;
  }
  const text = await request.text();
  if (new TextEncoder().encode(text).length > limit) {
    const err: any = new Error('Request body too large');
    err.status = 413;
    throw err;
  }
  if (!text) return {};
  try {
    const parsed = JSON.parse(text);
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    const err: any = new Error('Invalid JSON body');
    err.status = 400;
    throw err;
  }
}

function resolveLlm(body: any): LlmConfig | null {
  if (body?.skipLlm) return null;
  if (body && body.llm && typeof body.llm === 'object') {
    const cfg = normalizeLlmConfig(body.llm);
    if (cfg) return cfg;
    const hasAny = Boolean(body.llm.baseUrl || body.llm.model || body.llm.apiKey);
    if (hasAny) return null;
  }
  return llmFromEnv();
}

function handleScan(request: Request, body: any, ctx: ExecutionContext): Response {
  const rawInput = typeof body.input === 'string' ? body.input : '';
  try {
    resolveInput(rawInput);
  } catch (e: any) {
    return json(400, { error: e instanceof InputError ? e.message : e?.message || 'Invalid input' });
  }

  const computeApiKey = String(body.computeApiKey || envGet('COMPUTE_API_KEY') || '').trim();
  if (!computeApiKey) {
    return json(400, {
      error: 'Missing Compute SDK API key. Open Settings and paste your key (it stays in this browser).',
    });
  }

  const computeBaseUrl =
    typeof body.computeBaseUrl === 'string' && body.computeBaseUrl.trim() ? body.computeBaseUrl.trim() : undefined;
  const llm = resolveLlm(body);
  const harness = body.harness === 'opencode' || body.harness === true ? 'opencode' : 'off';

  const encoder = new TextEncoder();
  const abort = new AbortController();
  let closed = false;
  let errorSent = false;

  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      const write = (chunk: string) => {
        if (closed) return;
        try {
          controller.enqueue(encoder.encode(chunk));
        } catch {
          closed = true;
        }
      };
      const emit = (ev: ScanEvent) => {
        if (closed) return;
        if (ev.type === 'error') errorSent = true;
        write(JSON.stringify(ev) + '\n');
      };

      write(': connected\n');
      const task = runScan({
        input: rawInput,
        computeApiKey,
        computeBaseUrl,
        llm,
        harness,
        emit,
        signal: abort.signal,
        skipLlm: !llm,
        scripts: SANDBOX_SCRIPTS,
      })
        .catch((e: any) => {
          if (!errorSent && !abort.signal.aborted) {
            emit({ type: 'error', message: e?.message || 'Scan failed unexpectedly' });
          }
        })
        .finally(() => {
          closed = true;
          try {
            controller.close();
          } catch {
            // stream was cancelled by the client
          }
        });
      if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(task);
    },
    cancel() {
      abort.abort();
      closed = true;
    },
  });

  if (request.signal.aborted) abort.abort();
  else request.signal.addEventListener('abort', () => abort.abort(), { once: true });

  return new Response(stream, {
    status: 200,
    headers: {
      ...SECURITY_HEADERS,
      'Content-Type': 'application/x-ndjson; charset=utf-8',
      'Cache-Control': 'no-cache, no-store, no-transform',
      'X-Accel-Buffering': 'no',
    },
  });
}

async function handleApi(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  const url = new URL(request.url);
  const pathname = url.pathname;
  const method = request.method.toUpperCase();

  if (pathname === '/api/health' && method === 'GET') {
    return json(200, { ok: true, version: APP_VERSION, commit: env.SECURESAND_COMMIT || 'unknown' });
  }

  if (pathname === '/api/config' && method === 'GET') {
    const envLlm = llmFromEnv();
    return json(200, {
      version: APP_VERSION,
      commit: env.SECURESAND_COMMIT || 'unknown',
      presets: LLM_PRESETS,
      env: {
        computeKey: Boolean(envGet('COMPUTE_API_KEY')),
        llm: envLlm ? { baseUrl: envLlm.baseUrl, model: envLlm.model, hasKey: Boolean(envLlm.apiKey) } : null,
      },
      limits: { costCapUsd: 0.1, idleTimeoutMs: 120000 },
    });
  }

  if (pathname === '/api/validate-key' && method === 'POST') {
    const body = await readJsonBody(request);
    const key = String(body.computeApiKey || envGet('COMPUTE_API_KEY') || '').trim();
    if (!key) return json(400, { ok: false, error: 'Paste a Compute SDK API key first.' });
    const baseUrl =
      typeof body.computeBaseUrl === 'string' && body.computeBaseUrl.trim()
        ? body.computeBaseUrl.trim()
        : undefined;
    const client = new ComputeClient(key, baseUrl);
    const check = await client.validateKey();
    if (!check.ok) {
      return json(200, { ok: false, error: check.error || 'Key validation failed.' });
    }
    // Optional pricing info — never fail validation because of quote quirks.
    let ratePerHour: number | undefined;
    try {
      const plan = await client.planSandbox({ size: 'xsmall', timeoutMs: 120_000 });
      if (plan?.ratePerSecond) ratePerHour = plan.ratePerSecond * 3600;
    } catch {
      // ignore
    }
    return json(200, { ok: true, org: check.org, ratePerHour });
  }

  if (pathname === '/api/test-llm' && method === 'POST') {
    const body = await readJsonBody(request);
    const cfg = normalizeLlmConfig(body.llm);
    if (!cfg) return json(400, { ok: false, error: 'Base URL and model are required.' });
    try {
      const resp = await llmChat(
        cfg,
        [
          { role: 'system', content: 'You are a connectivity test. Reply with exactly: pong' },
          { role: 'user', content: 'ping' },
        ],
        { maxTokens: 12, timeoutMs: 25_000, temperature: 0 },
      );
      const reply = (resp.content || '').trim().slice(0, 120);
      return json(200, { ok: true, reply: reply || '(empty response)' });
    } catch (e: any) {
      return json(200, { ok: false, error: e?.message || String(e) });
    }
  }

  if (pathname === '/api/scan' && method === 'POST') {
    const body = await readJsonBody(request);
    return handleScan(request, body, ctx);
  }

  return json(404, { error: 'Not found' });
}

export default {
  async fetch(request: Request, env: Env = {}, ctx?: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    if (!url.pathname.startsWith('/api/')) {
      if (env.ASSETS) return env.ASSETS.fetch(request);
      return new Response('Not found', { status: 404 });
    }
    const context: ExecutionContext = ctx || { waitUntil: () => {} };
    try {
      return await handleApi(request, env, context);
    } catch (e: any) {
      return json(e?.status || 500, { error: e?.message || 'Internal server error' });
    }
  },
};
