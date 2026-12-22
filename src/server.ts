import http from 'node:http';
import { execFileSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { APP_VERSION, runScan } from './scan.ts';
import { resolveInput, InputError } from './input.ts';
import { ComputeClient } from './compute.ts';
import { LLM_PRESETS, llmChat, llmFromEnv, normalizeLlmConfig } from './llm.ts';
import type { LlmConfig, ScanEvent } from './types.ts';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(HERE, '..', 'public');
const SANDBOX_DIR = path.join(HERE, '..', 'sandbox');
const SANDBOX_SCRIPT_FILES = ['decoys.sh', 'run_monitored.sh', 'evidence.py', 'static_scan.py'];
const BUILD_COMMIT = process.env.SECURESAND_COMMIT || (() => {
  try {
    return execFileSync('git', ['rev-parse', '--short', 'HEAD'], { cwd: path.join(HERE, '..'), encoding: 'utf8' }).trim();
  } catch {
    return 'local';
  }
})();

let sandboxScriptsCache: Promise<Record<string, string>> | null = null;
function loadSandboxScripts(): Promise<Record<string, string>> {
  if (!sandboxScriptsCache) {
    sandboxScriptsCache = Promise.all(
      SANDBOX_SCRIPT_FILES.map(async (name) => [name, await readFile(path.join(SANDBOX_DIR, name), 'utf8')] as const),
    ).then((entries) => Object.fromEntries(entries));
    sandboxScriptsCache.catch(() => {
      sandboxScriptsCache = null;
    });
  }
  return sandboxScriptsCache;
}

const MIME: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
};

function setSecurityHeaders(res: http.ServerResponse) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
}

function sendJson(res: http.ServerResponse, status: number, body: unknown) {
  if (res.writableEnded) return;
  const text = JSON.stringify(body);
  setSecurityHeaders(res);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': Buffer.byteLength(text),
  });
  res.end(text);
}

async function readJsonBody(req: http.IncomingMessage, limit = 350_000): Promise<any> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
    total += buf.length;
    if (total > limit) {
      const err: any = new Error('Request body too large');
      err.status = 413;
      throw err;
    }
    chunks.push(buf);
  }
  if (total === 0) return {};
  const text = Buffer.concat(chunks).toString('utf8');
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
    // Explicitly provided but incomplete → don't silently use env unless fields empty.
    const hasAny = Boolean(body.llm.baseUrl || body.llm.model || body.llm.apiKey);
    if (hasAny) return null;
  }
  return llmFromEnv();
}

async function handleScan(req: http.IncomingMessage, res: http.ServerResponse) {
  let body: any;
  try {
    body = await readJsonBody(req);
  } catch (e: any) {
    sendJson(res, e?.status || 400, { error: e?.message || 'Bad request' });
    return;
  }

  const rawInput = typeof body.input === 'string' ? body.input : '';
  try {
    resolveInput(rawInput);
  } catch (e: any) {
    sendJson(res, 400, { error: e instanceof InputError ? e.message : e?.message || 'Invalid input' });
    return;
  }

  const computeApiKey = String(body.computeApiKey || process.env.COMPUTE_API_KEY || '').trim();
  if (!computeApiKey) {
    sendJson(res, 400, {
      error: 'Missing Compute SDK API key. Open Settings and paste your key (it stays in this browser).',
    });
    return;
  }

  const computeBaseUrl =
    typeof body.computeBaseUrl === 'string' && body.computeBaseUrl.trim() ? body.computeBaseUrl.trim() : undefined;
  const llm = resolveLlm(body);
  const harness = body.harness === 'opencode' || body.harness === true ? 'opencode' : 'off';

  setSecurityHeaders(res);
  res.writeHead(200, {
    'Content-Type': 'application/x-ndjson; charset=utf-8',
    'Cache-Control': 'no-cache, no-store, no-transform',
    'X-Accel-Buffering': 'no',
    Connection: 'keep-alive',
  });
  // Ensure headers are flushed immediately.
  res.write(': connected\n');

  const controller = new AbortController();
  let ended = false;
  res.on('close', () => {
    if (!res.writableEnded && !ended) {
      controller.abort();
    }
  });

  let errorSent = false;
  const emit = (ev: ScanEvent) => {
    if (ended || res.writableEnded) return;
    if (ev.type === 'error') errorSent = true;
    try {
      res.write(JSON.stringify(ev) + '\n');
    } catch {
      // socket closed
    }
  };

  try {
    await runScan({
      input: rawInput,
      computeApiKey,
      computeBaseUrl,
      llm,
      harness,
      emit,
      signal: controller.signal,
      skipLlm: !llm,
      scripts: await loadSandboxScripts(),
    });
  } catch (e: any) {
    if (!errorSent && !controller.signal.aborted) {
      emit({ type: 'error', message: e?.message || 'Scan failed unexpectedly' });
    }
  } finally {
    ended = true;
    if (!res.writableEnded) {
      try {
        res.end();
      } catch {
        // ignore
      }
    }
  }
}

async function serveStatic(req: http.IncomingMessage, res: http.ServerResponse, pathname: string) {
  let rel = pathname === '/' ? '/index.html' : pathname;
  try {
    rel = decodeURIComponent(rel);
  } catch {
    sendJson(res, 400, { error: 'Bad path' });
    return;
  }
  if (rel.includes('\0') || rel.split('/').includes('..')) {
    sendJson(res, 400, { error: 'Bad path' });
    return;
  }
  const filePath = path.join(PUBLIC_DIR, rel);
  if (!filePath.startsWith(PUBLIC_DIR + path.sep) && filePath !== PUBLIC_DIR) {
    sendJson(res, 403, { error: 'Forbidden' });
    return;
  }
  try {
    const data = await readFile(filePath);
    const ext = path.extname(filePath).toLowerCase();
    setSecurityHeaders(res);
    res.writeHead(200, {
      'Content-Type': MIME[ext] || 'application/octet-stream',
      'Cache-Control': 'no-cache',
      'Content-Length': data.length,
    });
    res.end(data);
  } catch {
    if (pathname === '/favicon.ico') {
      res.writeHead(204);
      res.end();
      return;
    }
    sendJson(res, 404, { error: 'Not found' });
  }
}

export function createServer(): http.Server {
  const server = http.createServer(async (req, res) => {
    const method = (req.method || 'GET').toUpperCase();
    let pathname = '/';
    try {
      pathname = new URL(req.url || '/', 'http://localhost').pathname;
    } catch {
      sendJson(res, 400, { error: 'Bad URL' });
      return;
    }

    try {
      if (pathname === '/api/health' && method === 'GET') {
        sendJson(res, 200, { ok: true, version: APP_VERSION, commit: BUILD_COMMIT });
        return;
      }

      if (pathname === '/api/config' && method === 'GET') {
        const envLlm = llmFromEnv();
        sendJson(res, 200, {
          version: APP_VERSION,
          commit: BUILD_COMMIT,
          presets: LLM_PRESETS,
          env: {
            computeKey: Boolean(process.env.COMPUTE_API_KEY),
            llm: envLlm ? { baseUrl: envLlm.baseUrl, model: envLlm.model, hasKey: Boolean(envLlm.apiKey) } : null,
          },
          limits: { costCapUsd: 0.1, idleTimeoutMs: 120000 },
        });
        return;
      }

      if (pathname === '/api/validate-key' && method === 'POST') {
        const body = await readJsonBody(req);
        const key = String(body.computeApiKey || process.env.COMPUTE_API_KEY || '').trim();
        if (!key) {
          sendJson(res, 400, { ok: false, error: 'Paste a Compute SDK API key first.' });
          return;
        }
        const baseUrl =
          typeof body.computeBaseUrl === 'string' && body.computeBaseUrl.trim()
            ? body.computeBaseUrl.trim()
            : undefined;
        const client = new ComputeClient(key, baseUrl);
        const check = await client.validateKey();
        if (!check.ok) {
          sendJson(res, 200, { ok: false, error: check.error || 'Key validation failed.' });
          return;
        }
        let ratePerHour: number | undefined;
        try {
          const plan = await client.planSandbox({ size: 'xsmall', timeoutMs: 120_000 });
          if (plan?.ratePerSecond) ratePerHour = plan.ratePerSecond * 3600;
        } catch {
          // ignore pricing probe failures
        }
        sendJson(res, 200, { ok: true, org: check.org, ratePerHour });
        return;
      }

      if (pathname === '/api/test-llm' && method === 'POST') {
        const body = await readJsonBody(req);
        const cfg = normalizeLlmConfig(body.llm);
        if (!cfg) {
          sendJson(res, 400, { ok: false, error: 'Base URL and model are required.' });
          return;
        }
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
          sendJson(res, 200, { ok: true, reply: reply || '(empty response)' });
        } catch (e: any) {
          sendJson(res, 200, { ok: false, error: e?.message || String(e) });
        }
        return;
      }

      if (pathname === '/api/scan' && method === 'POST') {
        await handleScan(req, res);
        return;
      }

      if (method === 'GET') {
        await serveStatic(req, res, pathname);
        return;
      }

      sendJson(res, 404, { error: 'Not found' });
    } catch (e: any) {
      if (!res.headersSent) {
        sendJson(res, e?.status || 500, { error: e?.message || 'Internal server error' });
      } else if (!res.writableEnded) {
        try {
          res.end();
        } catch {
          // ignore
        }
      }
    }
  });

  server.requestTimeout = 0;
  server.headersTimeout = 60_000;
  server.keepAliveTimeout = 65_000;
  return server;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const port = Number(process.env.PORT || 3000);
  const host = process.env.HOST || '127.0.0.1';
  const server = createServer();
  server.on('error', (err: any) => {
    if (err?.code === 'EADDRINUSE') {
      console.error(`Port ${port} is already in use. Try PORT=3001 bun start`);
      process.exit(1);
    }
    console.error('Server error:', err);
    process.exit(1);
  });
  server.listen(port, host, () => {
    console.log(`SecureSand v${APP_VERSION} listening on http://${host === '0.0.0.0' ? 'localhost' : host}:${port}`);
    console.log('Open that URL, add your Compute SDK API key in Settings, and paste something to inspect.');
  });
}
