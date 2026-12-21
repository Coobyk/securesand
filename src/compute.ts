import type { CommandResult, SandboxInfo } from './types.ts';
import { envGet } from './env.ts';

export class ComputeError extends Error {
  status: number;
  detail?: string;
  constructor(message: string, status = 0, detail?: string) {
    super(message);
    this.name = 'ComputeError';
    this.status = status;
    this.detail = detail;
  }
}

export interface CreateSandboxParams {
  label?: string;
  timeoutMs?: number;
  size?: string;
  image?: string;
  dryRun?: boolean;
  only?: string[];
  byok?: string;
  idempotencyKey?: string;
}

export interface PlanResult {
  ok: boolean;
  reason?: string;
  ratePerSecond?: number;
  estimatedCostUsd?: number;
  requiredHoldUsd?: number;
  creditBalanceUsd?: number;
  placement?: unknown;
  raw?: unknown;
}

function num(v: unknown): number | undefined {
  return typeof v === 'number' && Number.isFinite(v) ? v : undefined;
}

function rateToPerSecond(rate: any): number | undefined {
  if (!rate || typeof rate !== 'object') return undefined;
  const perSec = num(rate.rateUsd?.perSecond) ?? num(rate.perSecond);
  if (perSec !== undefined) return perSec;
  const usd = num(rate.usd);
  const per = rate.per;
  if (usd === undefined || !per) return undefined;
  const div = per === 'second' ? 1 : per === 'minute' ? 60 : per === 'hour' ? 3600 : per === 'day' ? 86400 : 3600;
  return usd / div;
}

export class ComputeClient {
  private apiKey: string;
  readonly baseUrl: string;
  /** Outbound fetch count for this client (Worker subrequest budgeting). */
  subrequestCount = 0;
  /**
   * Soft cap so we stop the agent and still destroy the sandbox.
   * Workers Free ≈ 50 external subrequests; Paid is much higher.
   * Override with SECURESAND_SUBREQUEST_BUDGET when on Paid.
   */
  // Keep a larger reserve under Workers Free's 50-request hard ceiling. One
  // sandbox command is one request, and the analyst can otherwise spend the
  // remaining allowance before evidence collection and cleanup.
  subrequestBudget = 38;

  constructor(apiKey: string, baseUrl?: string, opts?: { subrequestBudget?: number }) {
    this.apiKey = apiKey.trim();
    const envBase = envGet('SECURESAND_COMPUTE_API_URL') || envGet('COMPUTE_API_URL');
    this.baseUrl = (baseUrl || envBase || 'https://platform.computesdk.com/api/v1').replace(/\/+$/, '');
    const envBudget = Number(envGet('SECURESAND_SUBREQUEST_BUDGET') || '');
    if (opts?.subrequestBudget !== undefined) this.subrequestBudget = opts.subrequestBudget;
    else if (Number.isFinite(envBudget) && envBudget > 10) this.subrequestBudget = Math.floor(envBudget);
  }

  remainingSubrequests(): number {
    return Math.max(0, this.subrequestBudget - this.subrequestCount);
  }

  private headers(extra: Record<string, string> = {}): Record<string, string> {
    return {
      Authorization: `Bearer ${this.apiKey}`,
      'Content-Type': 'application/json',
      Accept: 'application/json',
      ...extra,
    };
  }

  private async request<T = any>(
    method: string,
    path: string,
    body?: unknown,
    opts: { timeoutMs?: number; retries?: number; accept?: string } = {},
  ): Promise<T> {
    const timeoutMs = opts.timeoutMs ?? 60_000;
    const retries = opts.retries ?? 0;
    let lastErr: unknown;
    for (let attempt = 0; attempt <= retries; attempt++) {
      try {
        if (this.subrequestCount >= this.subrequestBudget) {
          throw new ComputeError(
            'Subrequest budget exhausted — stopping before Cloudflare kills the Worker. Sandbox will be destroyed.',
            429,
          );
        }
        this.subrequestCount += 1;
        const res = await fetch(this.baseUrl + path, {
          method,
          headers: this.headers(opts.accept ? { Accept: opts.accept } : {}),
          body: body === undefined ? undefined : JSON.stringify(body),
          signal: AbortSignal.timeout(timeoutMs),
        });
        const text = await res.text();
        let data: any = null;
        if (text) {
          try {
            data = JSON.parse(text);
          } catch {
            data = text;
          }
        }
        if (!res.ok) {
          const msg =
            (data && typeof data === 'object' && (data.error || data.message)) ||
            (typeof data === 'string' && data.slice(0, 300)) ||
            `HTTP ${res.status}`;
          const err = new ComputeError(String(msg), res.status, text.slice(0, 500));
          // Retry only idempotent methods on 5xx / 429
          if (attempt < retries && (res.status >= 500 || res.status === 429) && (method === 'GET' || method === 'DELETE')) {
            lastErr = err;
            await sleep(600 * (attempt + 1));
            continue;
          }
          throw err;
        }
        return data as T;
      } catch (e: any) {
        if (e instanceof ComputeError) throw e;
        lastErr = e;
        if (attempt < retries && (method === 'GET' || method === 'DELETE')) {
          await sleep(600 * (attempt + 1));
          continue;
        }
        if (e?.name === 'TimeoutError' || e?.name === 'AbortError') {
          throw new ComputeError(`ComputeSDK request timed out after ${Math.round(timeoutMs / 1000)}s`, 0, String(e));
        }
        throw new ComputeError(`ComputeSDK request failed: ${e?.message || e}`, 0, String(e));
      }
    }
    throw lastErr instanceof Error ? lastErr : new ComputeError('ComputeSDK request failed');
  }

  async validateKey(): Promise<{ ok: boolean; org?: string; error?: string }> {
    // Prefer the same path scans use: dry-run sandbox create.
    // /me and /sandboxes/options are not available (or behave differently) for every key type.
    try {
      const plan = await this.planSandbox({ size: 'xsmall', timeoutMs: 120_000, label: 'securesand-validate' });
      if (plan) {
        // Auth succeeded if the API accepted the key and returned a plan payload
        // (even when plan.ok is false due to credit/capacity — that still means the key works).
        let org: string | undefined;
        try {
          const me = await this.request<any>('GET', '/me', undefined, { timeoutMs: 10_000 });
          const orgs = me?.organizations || me?.orgs || me?.memberships || [];
          if (Array.isArray(orgs) && orgs.length > 0) {
            org = orgs[0]?.name || orgs[0]?.slug || orgs[0]?.organization?.name;
          }
          if (!org && me?.organization?.name) org = me.organization.name;
        } catch {
          // org label is optional
        }
        return { ok: true, org };
      }
    } catch (e: any) {
      const status = e instanceof ComputeError ? e.status : 0;
      if (status === 401 || status === 403) {
        return { ok: false, error: 'Invalid or unauthorized API key.' };
      }
    }

    try {
      const me = await this.request<any>('GET', '/me', undefined, { timeoutMs: 15_000 });
      const orgs = me?.organizations || me?.orgs || me?.memberships || [];
      let org: string | undefined;
      if (Array.isArray(orgs) && orgs.length > 0) {
        org = orgs[0]?.name || orgs[0]?.slug || orgs[0]?.organization?.name;
      }
      if (!org && me?.organization?.name) org = me.organization.name;
      return { ok: true, org };
    } catch (e: any) {
      const status = e instanceof ComputeError ? e.status : 0;
      if (status === 401 || status === 403) return { ok: false, error: 'Invalid or unauthorized API key.' };
    }

    // Last resort: list sandboxes (auth-only probe).
    try {
      await this.request('GET', '/sandboxes?limit=1', undefined, { timeoutMs: 15_000 });
      return { ok: true };
    } catch (e: any) {
      const status = e instanceof ComputeError ? e.status : 0;
      if (status === 401 || status === 403) return { ok: false, error: 'Invalid or unauthorized API key.' };
      return { ok: false, error: e?.message || 'Could not validate key.' };
    }
  }

  async planSandbox(params: CreateSandboxParams): Promise<PlanResult | null> {
    try {
      const res = await this.request<any>(
        'POST',
        '/sandboxes',
        { ...params, dryRun: true },
        { timeoutMs: 25_000 },
      );
      const plan = res?.plan || res;
      if (!plan || typeof plan !== 'object') return null;
      const ratePerSecond =
        rateToPerSecond(plan.rate) ??
        rateToPerSecond(plan.placement?.rate) ??
        num(plan.placement?.rateUsd?.perSecond);
      return {
        ok: plan.ok !== false,
        reason: plan.reason,
        ratePerSecond,
        estimatedCostUsd: num(plan.estimatedCostUsd),
        requiredHoldUsd: num(plan.requiredHoldUsd),
        creditBalanceUsd: num(plan.creditBalanceUsd),
        placement: plan.placement,
        raw: plan,
      };
    } catch {
      return null;
    }
  }

  async createSandbox(params: CreateSandboxParams): Promise<SandboxInfo> {
    const res = await this.request<any>('POST', '/sandboxes', params, { timeoutMs: 90_000 });
    const sb = res?.sandbox || res;
    if (!sb?.id) throw new ComputeError('ComputeSDK did not return a sandbox id', 0, JSON.stringify(res).slice(0, 400));
    const ratePerSecond =
      rateToPerSecond(sb.placement?.rate) ??
      num(sb.placement?.rateUsd?.perSecond) ??
      num(sb.cost?.rateUsd?.perSecond) ??
      rateToPerSecond(sb.rate);
    const ratePerHour =
      num(sb.placement?.rateUsd?.perHour) ??
      num(sb.cost?.rateUsd?.perHour) ??
      (ratePerSecond !== undefined ? ratePerSecond * 3600 : undefined);
    return {
      id: String(sb.id),
      provider: sb.provider,
      ratePerHour,
      ratePerSecond,
      estimatedCostUsd: num(sb.estimatedCostUsd),
      timeoutMs: num(sb.timeoutMs),
      raw: sb,
    };
  }

  async getSandbox(id: string): Promise<any> {
    return this.request('GET', `/sandboxes/${encodeURIComponent(id)}`, undefined, { timeoutMs: 20_000 });
  }

  async destroySandbox(id: string): Promise<void> {
    // Single attempt — retries burn scarce Worker subrequests after a long scan.
    await this.request('DELETE', `/sandboxes/${encodeURIComponent(id)}`, undefined, {
      timeoutMs: 30_000,
      retries: 0,
    });
  }

  async runCommand(id: string, command: string, timeoutMs = 120_000): Promise<CommandResult> {
    if (command.length > 65_536) throw new ComputeError('Command is too long for ComputeSDK (64 KB limit).');
    const res = await this.request<any>(
      'POST',
      `/sandboxes/${encodeURIComponent(id)}/commands`,
      { command, timeoutMs },
      { timeoutMs: timeoutMs + 35_000, accept: 'application/json' },
    );
    return {
      commandId: res?.commandId,
      exitCode: typeof res?.exitCode === 'number' ? res.exitCode : 0,
      durationMs: res?.durationMs,
      stdout: typeof res?.stdout === 'string' ? res.stdout : '',
      stderr: typeof res?.stderr === 'string' ? res.stderr : '',
    };
  }

  async startProcess(
    id: string,
    opts: { command: string; cwd?: string; env?: Record<string, string> },
  ): Promise<{ jobId: string; id?: string; pid?: number }> {
    const res = await this.request<any>('POST', `/sandboxes/${encodeURIComponent(id)}/processes`, opts, {
      timeoutMs: 30_000,
    });
    const p = res?.process || res;
    if (!p?.jobId) throw new ComputeError('ComputeSDK did not return a job id', 0, JSON.stringify(res).slice(0, 300));
    return { jobId: String(p.jobId), id: p.id, pid: p.pid };
  }

  async killProcess(id: string, jobId: string, signal = 'SIGKILL'): Promise<void> {
    await this.request(
      'POST',
      `/sandboxes/${encodeURIComponent(id)}/processes/${encodeURIComponent(jobId)}/kill`,
      { signal },
      { timeoutMs: 15_000 },
    );
  }

  /** Write a file into the sandbox via base64 chunks over run_command. */
  async writeFile(id: string, path: string, content: string | Uint8Array, executable = false): Promise<void> {
    const b64 = toBase64(content);
    const dir = path.slice(0, path.lastIndexOf('/')) || '/';
    const tmp = `${path}.b64`;
    const chunkSize = 36_000;
    const first = await this.runCommand(
      id,
      `mkdir -p '${dir}' && rm -f '${tmp}' && : > '${tmp}'`,
      30_000,
    );
    if (first.exitCode !== 0) throw new ComputeError(`Could not prepare ${path}: ${first.stderr.slice(0, 200)}`);
    for (let i = 0; i < b64.length; i += chunkSize) {
      const chunk = b64.slice(i, i + chunkSize);
      const r = await this.runCommand(id, `printf '%s' '${chunk}' >> '${tmp}'`, 30_000);
      if (r.exitCode !== 0) throw new ComputeError(`Could not upload ${path}: ${r.stderr.slice(0, 200)}`);
    }
    const fin = await this.runCommand(
      id,
      `base64 -d '${tmp}' > '${path}' && rm -f '${tmp}'${executable ? ` && chmod +x '${path}'` : ''}`,
      30_000,
    );
    if (fin.exitCode !== 0) throw new ComputeError(`Could not finalize ${path}: ${fin.stderr.slice(0, 200)}`);
  }
}

function toBase64(content: string | Uint8Array): string {
  const bytes = typeof content === 'string' ? new TextEncoder().encode(content) : content;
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

export function shellQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}
