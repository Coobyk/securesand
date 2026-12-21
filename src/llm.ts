import type { LlmConfig, LlmMessage, ToolCall } from './types.ts';
import { envGet } from './env.ts';

export interface LlmToolDef {
  type: 'function';
  function: {
    name: string;
    description: string;
    parameters: Record<string, unknown>;
  };
}

export interface LlmResponse {
  content: string;
  toolCalls: ToolCall[];
}

export class LlmError extends Error {
  status?: number;
  constructor(message: string, status?: number) {
    super(message);
    this.name = 'LlmError';
    this.status = status;
  }
}

export const LLM_PRESETS: Record<string, { label: string; baseUrl: string; model: string; needsKey: boolean; hint: string }> = {
  'opencode-zen': {
    label: 'OpenCode Zen',
    baseUrl: 'https://opencode.ai/zen/v1',
    model: 'deepseek-v4.1-flash-free',
    needsKey: false,
    hint: 'Optional key. Falls back to deterministic probes.',
  },
  openrouter: {
    label: 'OpenRouter',
    baseUrl: 'https://openrouter.ai/api/v1',
    model: 'deepseek/deepseek-chat-v3.1:free',
    needsKey: true,
    hint: 'Requires an OpenRouter API key.',
  },
  openai: {
    label: 'OpenAI',
    baseUrl: 'https://api.openai.com/v1',
    model: 'gpt-4o-mini',
    needsKey: true,
    hint: 'Requires an OpenAI API key.',
  },
  groq: {
    label: 'Groq',
    baseUrl: 'https://api.groq.com/openai/v1',
    model: 'openai/gpt-oss-120b',
    needsKey: true,
    hint: 'Requires a Groq API key (console.groq.com). Default: openai/gpt-oss-120b.',
  },
  ollama: {
    label: 'Ollama (local)',
    baseUrl: 'http://127.0.0.1:11434/v1',
    model: 'qwen2.5:7b',
    needsKey: false,
    hint: 'Local server. No key needed.',
  },
  custom: {
    label: 'Custom (OpenAI-compatible)',
    baseUrl: '',
    model: '',
    needsKey: false,
    hint: 'Any OpenAI-compatible endpoint.',
  },
};

export function llmFromEnv(): LlmConfig | null {
  const baseUrl = envGet('LLM_BASE_URL') || envGet('OPENAI_BASE_URL');
  const model = envGet('LLM_MODEL') || envGet('OPENAI_MODEL');
  const apiKey =
    envGet('LLM_API_KEY') ||
    envGet('OPENAI_API_KEY') ||
    envGet('OPENROUTER_API_KEY') ||
    envGet('OPENCODE_API_KEY') ||
    envGet('GROQ_API_KEY');
  if (baseUrl && model) return { baseUrl, model, apiKey };
  // Convenience: GROQ_API_KEY alone wires the Groq preset defaults.
  const groqKey = envGet('GROQ_API_KEY');
  if (groqKey && !baseUrl && !model) {
    return {
      baseUrl: LLM_PRESETS.groq.baseUrl,
      model: envGet('GROQ_MODEL') || LLM_PRESETS.groq.model,
      apiKey: groqKey,
      provider: 'groq',
    };
  }
  if (apiKey && envGet('OPENAI_BASE_URL') === undefined && model) {
    return { baseUrl: 'https://api.openai.com/v1', model, apiKey };
  }
  return null;
}

export function normalizeLlmConfig(cfg: Partial<LlmConfig> | null | undefined): LlmConfig | null {
  if (!cfg) return null;
  const baseUrl = (cfg.baseUrl || '').trim();
  const model = (cfg.model || '').trim();
  const apiKey = (cfg.apiKey || '').trim();
  if (!baseUrl || !model) return null;
  if (!/^https?:\/\//i.test(baseUrl)) return null;
  return { baseUrl, model, apiKey: apiKey || undefined, provider: cfg.provider };
}

function chatUrl(baseUrl: string): string {
  const clean = baseUrl.replace(/\/+$/, '');
  if (/\/chat\/completions$/i.test(clean)) return clean;
  return `${clean}/chat/completions`;
}

export async function llmChat(
  cfg: LlmConfig,
  messages: LlmMessage[],
  opts: { tools?: LlmToolDef[]; maxTokens?: number; timeoutMs?: number; temperature?: number } = {},
): Promise<LlmResponse> {
  const body: Record<string, unknown> = {
    model: cfg.model,
    messages,
    temperature: opts.temperature ?? 0.2,
    max_tokens: opts.maxTokens ?? 1200,
  };
  if (opts.tools && opts.tools.length > 0) {
    body.tools = opts.tools;
    body.tool_choice = 'auto';
  }
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Accept: 'application/json',
  };
  if (cfg.apiKey) headers.Authorization = `Bearer ${cfg.apiKey}`;
  if (/openrouter\.ai/i.test(cfg.baseUrl)) {
    headers['HTTP-Referer'] = 'https://securesand.coobyk.com';
    headers['X-Title'] = 'SecureSand';
  }
  // Groq is OpenAI-compatible; parallel tool calls are supported on production chat models.
  if (/api\.groq\.com/i.test(cfg.baseUrl) && opts.tools && opts.tools.length > 0) {
    body.parallel_tool_calls = true;
  }
  let res: Response;
  try {
    res = await fetch(chatUrl(cfg.baseUrl), {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(opts.timeoutMs ?? 90_000),
    });
  } catch (e: any) {
    if (e?.name === 'TimeoutError' || e?.name === 'AbortError') {
      throw new LlmError('LLM request timed out');
    }
    throw new LlmError(`LLM request failed: ${e?.message || e}`);
  }
  const text = await res.text();
  let data: any = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  if (!res.ok) {
    let msg = '';
    if (data && typeof data === 'object') {
      msg = data?.error?.message || data?.error || data?.message || '';
      if (typeof msg !== 'string') msg = JSON.stringify(msg);
    }
    if (!msg) msg = typeof data === 'string' ? data.slice(0, 300) : `HTTP ${res.status}`;
    throw new LlmError(`LLM error (${res.status}): ${String(msg).slice(0, 300)}`, res.status);
  }
  const msg = data?.choices?.[0]?.message;
  if (!msg) {
    const err = data?.error?.message || data?.error || 'LLM returned no choices';
    throw new LlmError(String(err));
  }
  let content = '';
  if (typeof msg.content === 'string') content = msg.content;
  else if (Array.isArray(msg.content)) {
    content = msg.content
      .map((p: any) => (typeof p === 'string' ? p : p?.text || ''))
      .join('');
  }
  const toolCalls: ToolCall[] = [];
  if (Array.isArray(msg.tool_calls)) {
    for (const tc of msg.tool_calls) {
      const name = tc?.function?.name;
      if (!name) continue;
      let args = tc?.function?.arguments;
      if (typeof args !== 'string') args = JSON.stringify(args ?? {});
      toolCalls.push({ id: String(tc.id || `call_${toolCalls.length}`), name: String(name), arguments: args });
    }
  }
  return { content, toolCalls };
}

export function parseJsonLoose<T = any>(text: string): T | null {
  if (!text) return null;
  let t = text.trim();
  const fence = t.match(/```(?:json)?\s*([\s\S]*?)```/i);
  if (fence) t = fence[1].trim();
  try {
    return JSON.parse(t) as T;
  } catch {
    const start = t.indexOf('{');
    const end = t.lastIndexOf('}');
    if (start >= 0 && end > start) {
      try {
        return JSON.parse(t.slice(start, end + 1)) as T;
      } catch {
        return null;
      }
    }
    return null;
  }
}
