import { initSandBackground, burstSandFromElement } from '/sand.js';
import { iconEl } from '/icons.js';

const SETTINGS_KEY = 'securesand.settings';
const HISTORY_KEY = 'securesand.history';
const HISTORY_LIMIT = 25;
const COST_CAP = 0.1;

const FALLBACK_PRESETS = {
  'opencode-zen': {
    label: 'OpenCode Zen',
    baseUrl: 'https://opencode.ai/zen/v1',
    model: 'deepseek-v4.1-flash-free',
    needsKey: false,
    hint: 'Free models may be rate-limited or require a key. Falls back to deterministic probes if unavailable.',
  },
  openrouter: {
    label: 'OpenRouter',
    baseUrl: 'https://openrouter.ai/api/v1',
    model: 'deepseek/deepseek-chat-v3.1:free',
    needsKey: true,
    hint: 'Use any OpenRouter API key. Free models work well for this agent loop.',
  },
  openai: {
    label: 'OpenAI',
    baseUrl: 'https://api.openai.com/v1',
    model: 'gpt-4o-mini',
    needsKey: true,
    hint: 'Standard OpenAI API key.',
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
    hint: 'Point at a local Ollama / LM Studio / vLLM OpenAI-compatible server. No key needed.',
  },
  custom: {
    label: 'Custom (OpenAI-compatible)',
    baseUrl: '',
    model: '',
    needsKey: false,
    hint: 'Any OpenAI-compatible /chat/completions endpoint.',
  },
};

const DEFAULT_SETTINGS = {
  computeApiKey: '',
  computeBaseUrl: '',
  llmEnabled: true,
  llmPreset: 'opencode-zen',
  agentHarness: false,
  llm: {
    provider: 'opencode-zen',
    baseUrl: FALLBACK_PRESETS['opencode-zen'].baseUrl,
    model: FALLBACK_PRESETS['opencode-zen'].model,
    apiKey: '',
  },
};

const state = {
  settings: loadSettings(),
  history: loadHistory(),
  presets: FALLBACK_PRESETS,
  config: { env: { computeKey: false, llm: null } },
  currentReport: null,
  activeHistoryId: null,
  scanning: false,
  abort: null,
  timer: null,
  startedAt: 0,
  live: freshLive(),
  reportTab: null,
};

function freshLive() {
  return {
    phases: [],
    logs: [],
    steps: [],
    sandbox: null,
    costUsd: 0,
    elapsedMs: 0,
    percent: 0,
    status: 'Starting…',
    kaboom: null,
    error: null,
  };
}

const VERDICT_UI = {
  clean: { label: 'Safe', cls: 'clean' },
  suspicious: { label: 'Questionable', cls: 'suspicious' },
  dangerous: { label: 'Unsafe', cls: 'dangerous' },
  inconclusive: { label: 'Questionable', cls: 'inconclusive' },
};

function verdictLabel(verdict) {
  return (VERDICT_UI[verdict] || VERDICT_UI.inconclusive).label;
}

const PHASE_PROGRESS = {
  input: [3, 8],
  sandbox: [10, 20],
  setup: [22, 32],
  harness: [32, 34],
  fetch: [34, 45],
  static: [47, 56],
  monitor: [58, 64],
  probe: [66, 78],
  agent: [68, 82],
  evidence: [84, 91],
  kaboom: [92, 96],
  analyze: [97, 99],
  report: [100, 100],
};

const PHASE_STATUS = {
  input: 'Checking input',
  sandbox: 'Starting sandbox',
  setup: 'Preparing sandbox',
  harness: 'Installing coding agent',
  fetch: 'Fetching artifact',
  static: 'Inspecting files',
  monitor: 'Arming monitors',
  probe: 'Running checks',
  agent: 'Investigating',
  evidence: 'Collecting evidence',
  kaboom: 'Cleaning up',
  analyze: 'Analyzing results',
  report: 'Finishing up',
};

/** Fixed pipeline shown on the analysis screen (waiting → in progress → done). */
const PIPELINE_STEPS = [
  { id: 'input', title: 'Input detected' },
  { id: 'sandbox', title: 'Sandbox created' },
  { id: 'setup', title: 'Monitoring harness ready' },
  { id: 'fetch', title: 'Artifact fetched' },
  { id: 'static', title: 'Static inspection done' },
  { id: 'monitor', title: 'Arming syscall + network monitors' },
  { id: 'probe', title: 'Running checks' },
  { id: 'agent', title: 'Analyst investigating' },
  { id: 'evidence', title: 'Collecting evidence' },
  { id: 'kaboom', title: 'Cleaning up sandbox' },
  { id: 'analyze', title: 'Analyzing results' },
  { id: 'report', title: 'Finishing up' },
];

// ---------- tiny DOM helper (textContent only → no HTML injection) ----------
function appendChildren(el, children) {
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    if (Array.isArray(child)) appendChildren(el, child);
    else if (child instanceof Node) el.appendChild(child);
    else el.appendChild(document.createTextNode(String(child)));
  }
}

function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = v;
      else if (k === 'dataset') Object.assign(el.dataset, v);
      else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v);
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v);
      else if (v === true) el.setAttribute(k, '');
      else el.setAttribute(k, String(v));
    }
  }
  appendChildren(el, children);
  return el;
}

const $ = (sel) => document.querySelector(sel);

// ---------- storage ----------
/** Known-good defaults for non-custom presets (hidden base/model fields). */
function presetDefaults(presetId) {
  const p = (state?.presets || FALLBACK_PRESETS)[presetId];
  if (!p || presetId === 'off' || presetId === 'custom') return null;
  return { baseUrl: (p.baseUrl || '').trim(), model: (p.model || '').trim() };
}

function loadSettings() {
  try {
    const raw = localStorage.getItem(SETTINGS_KEY);
    if (!raw) return structuredClone(DEFAULT_SETTINGS);
    const parsed = JSON.parse(raw);
    const merged = { ...structuredClone(DEFAULT_SETTINGS), ...(parsed || {}) };
    merged.llm = { ...structuredClone(DEFAULT_SETTINGS.llm), ...((parsed && parsed.llm) || {}) };
    // Keep non-custom presets on the current catalog model (e.g. Groq retired llama-3.3).
    const presetId = merged.llmEnabled === false ? null : merged.llmPreset || merged.llm?.provider;
    const defs = presetId && presetId !== 'custom' && presetId !== 'off' ? FALLBACK_PRESETS[presetId] : null;
    if (defs) {
      if (!merged.llm.baseUrl || merged.llm.baseUrl === defs.baseUrl) merged.llm.baseUrl = defs.baseUrl;
      // Always refresh model when it matches an old Groq default or is empty.
      if (
        !merged.llm.model ||
        (presetId === 'groq' && /llama-3\.3-70b-versatile/i.test(merged.llm.model))
      ) {
        merged.llm.model = defs.model;
      }
      if (presetId === 'groq') {
        merged.llm.baseUrl = defs.baseUrl;
        if (!merged.llm.model || /llama-3\.3/i.test(merged.llm.model)) merged.llm.model = defs.model;
      }
    }
    return merged;
  } catch {
    return structuredClone(DEFAULT_SETTINGS);
  }
}

function persistSettings() {
  try {
    localStorage.setItem(SETTINGS_KEY, JSON.stringify(state.settings));
  } catch {
    // ignore storage errors
  }
}

function loadHistory() {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    if (!raw) return [];
    const arr = JSON.parse(raw);
    if (!Array.isArray(arr)) return [];
    return arr.filter((r) => r && typeof r === 'object' && r.id && r.createdAt);
  } catch {
    return [];
  }
}

/** Short label for history list — prefers report headline, else a tight input title. */
function historyTitle(report) {
  const rawHeadline = String(report?.headline || '').trim();
  if (rawHeadline) {
    // Prefer first clause / sentence, keep it short for the list.
    let t = rawHeadline.split(/[.|·\n]/)[0].trim() || rawHeadline;
    t = t.replace(/^(safe|unsafe|questionable|clean|suspicious|dangerous)\s*[:—-]\s*/i, '').trim();
    if (t.length > 56) t = `${t.slice(0, 53).trim()}…`;
    return t || rawHeadline.slice(0, 56);
  }
  const label = String(report?.input?.label || '').trim();
  const raw = String(report?.input?.raw || '').trim().replace(/\s+/g, ' ');
  if (label && label !== 'Scan' && !/^https?:\/\//i.test(label) && label.length <= 48) return label;
  if (/^https?:\/\/github\.com\/([^/]+\/[^/]+)/i.test(raw)) {
    return raw.match(/^https?:\/\/github\.com\/([^/]+\/[^/?#]+)/i)?.[1] || label || 'GitHub repo';
  }
  if (/^https?:\/\//i.test(raw)) {
    try {
      const u = new URL(raw);
      const path = u.pathname.replace(/\/+$/, '').split('/').filter(Boolean).pop();
      return path ? `${u.hostname}/${path}`.slice(0, 56) : u.hostname;
    } catch {
      return raw.slice(0, 56);
    }
  }
  if (raw.length > 48) return `${raw.slice(0, 45).trim()}…`;
  return raw || label || 'Scan';
}

function compactReport(report) {
  const r = structuredClone(report);
  r.title = historyTitle(r);
  if (r.logs) {
    if (r.logs.evidenceJson) r.logs.evidenceJson = r.logs.evidenceJson.slice(0, 22000);
    if (r.logs.straceExcerpt) r.logs.straceExcerpt = r.logs.straceExcerpt.slice(0, 5000);
    if (r.logs.tcpdumpLog) r.logs.tcpdumpLog = r.logs.tcpdumpLog.slice(0, 2000);
  }
  if (r.static) {
    if (r.static.readme) r.static.readme = r.static.readme.slice(0, 1400);
    if (r.static.files && r.static.files.length > 120) r.static.files = r.static.files.slice(0, 120);
    if (r.static.previews) {
      const keys = Object.keys(r.static.previews).slice(0, 4);
      const trimmed = {};
      for (const k of keys) trimmed[k] = String(r.static.previews[k]).slice(0, 1800);
      r.static.previews = trimmed;
    }
  }
  if (r.agent) {
    if (r.agent.transcript && r.agent.transcript.length > 60) {
      r.agent.transcript = r.agent.transcript.slice(-60);
    }
    for (const step of r.agent.transcript || []) {
      if (step.output) step.output = step.output.slice(0, 1800);
      if (step.detail) step.detail = step.detail.slice(0, 1000);
    }
  }
  if (r.processes && r.processes.runs) {
    for (const run of r.processes.runs) {
      if (run.stdout) run.stdout = run.stdout.slice(0, 2500);
      if (run.stderr) run.stderr = run.stderr.slice(0, 1200);
    }
  }
  return r;
}

function saveHistory(report) {
  const compact = compactReport(report);
  let list = [compact, ...state.history.filter((x) => x.id !== compact.id)].slice(0, HISTORY_LIMIT);
  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      localStorage.setItem(HISTORY_KEY, JSON.stringify(list));
      state.history = list;
      return;
    } catch {
      if (list.length <= 1) break;
      // Drop oldest entries and retry
      list = list.slice(0, Math.max(1, list.length - 1));
      if (list[0] && list[0].logs) {
        list = list.map((r) => ({ ...r, logs: { ...r.logs, evidenceJson: (r.logs?.evidenceJson || '').slice(0, 4000), straceExcerpt: '' } }));
      }
    }
  }
  state.history = list;
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(list));
  } catch {
    // give up silently
  }
}

// ---------- formatting ----------
function fmtBytes(n) {
  if (!Number.isFinite(n)) return '—';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function fmtDuration(seconds) {
  if (!Number.isFinite(seconds)) return '—';
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s}s`;
  return `${Math.floor(s / 60)}m ${s % 60}s`;
}

function fmtCost(usd) {
  return `$${(Number.isFinite(usd) ? usd : 0).toFixed(4)}`;
}

function fmtRelative(iso) {
  const t = new Date(iso).getTime();
  if (!Number.isFinite(t)) return '';
  const diff = Date.now() - t;
  if (diff < 60_000) return 'just now';
  if (diff < 3_600_000) return `${Math.floor(diff / 60_000)}m ago`;
  if (diff < 86_400_000) return `${Math.floor(diff / 3_600_000)}h ago`;
  return new Date(t).toLocaleDateString();
}

function truncate(s, n) {
  s = String(s || '');
  return s.length > n ? s.slice(0, n) + '…' : s;
}

// ---------- header pills ----------
function renderConfigPills() {
  const wrap = $('#config-pills');
  if (!wrap) return;
  wrap.replaceChildren();
  const s = state.settings;
  if (s.computeApiKey) {
    wrap.append(h('span', { class: 'pill pill-ok', text: 'Compute key saved' }));
  } else if (state.config?.env?.computeKey) {
    wrap.append(h('span', { class: 'pill pill-ok', text: 'Compute key (env)' }));
  } else {
    wrap.append(h('span', { class: 'pill pill-warn', text: 'No Compute key' }));
  }
  if (!s.llmEnabled) {
    wrap.append(h('span', { class: 'pill', text: 'Deterministic probes only' }));
  } else if (s.llm?.baseUrl && s.llm?.model) {
    const preset = state.presets[s.llmPreset] || {};
    const needsKey = preset.needsKey && !s.llm.apiKey;
    wrap.append(
      h('span', {
        class: `pill ${needsKey ? 'pill-warn' : 'pill-ok'}`,
        text: `LLM: ${truncate(s.llm.model, 26)}`,
        title: `${s.llm.baseUrl}${needsKey ? ' — no API key set' : ''}`,
      }),
    );
  } else if (state.config?.env?.llm) {
    wrap.append(h('span', { class: 'pill pill-ok', text: `LLM: ${truncate(state.config.env.llm.model, 26)} (env)` }));
  } else {
    wrap.append(h('span', { class: 'pill', text: 'Deterministic probes' }));
  }
}

// ---------- history ----------
function renderHistory() {
  const list = $('#history-list');
  const count = state.history.length;
  list.replaceChildren();
  if (count === 0) {
    list.append(h('div', { class: 'history-empty', text: 'No scans yet. Reports are saved in this browser only.' }));
    return;
  }
  for (const r of state.history) {
    const item = h(
      'div',
      {
        class: `history-item${state.activeHistoryId === r.id ? ' active' : ''}`,
        role: 'button',
        tabindex: '0',
        title: r.headline || r.title || r.input?.label || '',
        onClick: () => openReport(r),
        onKeydown: (e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            openReport(r);
          }
        },
      },
      h('span', { class: `verdict-dot ${r.verdict}` }),
      h(
        'div',
        { class: 'history-main' },
        h('div', { class: 'history-label', text: r.title || historyTitle(r) }),
        h('div', { class: 'history-meta' },
          h('span', { text: verdictLabel(r.verdict) }),
          h('span', { text: '·' }),
          h('span', { text: fmtRelative(r.createdAt) }),
        ),
      ),
      (() => {
        const del = h('button', {
          class: 'history-del',
          type: 'button',
          title: 'Delete scan',
          onClick: (e) => {
            e.stopPropagation();
            deleteHistory(r.id);
          },
        });
        del.append(iconEl('x', 14));
        return del;
      })(),
    );
    list.append(item);
  }
}

function deleteHistory(id) {
  state.history = state.history.filter((r) => r.id !== id);
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(state.history));
  } catch {
    // ignore
  }
  if (state.activeHistoryId === id) {
    state.activeHistoryId = null;
    state.currentReport = null;
    $('#report-section').classList.add('hidden');
  }
  renderHistory();
}

function clearHistory() {
  if (state.history.length === 0) return;
  if (!confirm('Clear all saved scan history from this browser?')) return;
  state.history = [];
  try {
    localStorage.removeItem(HISTORY_KEY);
  } catch {
    // ignore
  }
  renderHistory();
}

let panelKind = null;
let settingsBodyHeight = 0;
let panelHeightTimer = 0;

function setPanelNav(active) {
  const hist = $('#open-history');
  const sett = $('#open-settings');
  const about = $('#open-about');
  for (const [button, kind] of [[hist, 'history'], [sett, 'settings'], [about, 'about']]) {
    if (!button) continue;
    button.classList.toggle('is-active', active === kind);
    button.setAttribute('aria-expanded', active === kind ? 'true' : 'false');
  }
}

function measureSettingsBodyHeight() {
  const settings = $('#panel-settings');
  if (!settings) return 0;
  const wasActive = settings.classList.contains('is-active');
  const wasMeasuring = settings.classList.contains('is-measuring');
  settings.classList.add('is-measuring');
  settings.classList.remove('is-active');
  const h = Math.ceil(settings.scrollHeight);
  settings.classList.toggle('is-measuring', wasMeasuring);
  settings.classList.toggle('is-active', wasActive);
  if (h > 0) settingsBodyHeight = h;
  return settingsBodyHeight || h;
}

function renderAboutInfo() {
  const version = $('#about-version');
  const commit = $('#about-commit');
  if (version) version.textContent = state.config?.version ? `v${state.config.version}` : 'local';
  if (commit) {
    const sha = String(state.config?.commit || 'local');
    commit.textContent = sha;
    if (/^[a-f0-9]{7,40}$/i.test(sha)) {
      commit.href = `https://github.com/Coobyk/securesand/commit/${encodeURIComponent(sha)}`;
      commit.removeAttribute('aria-disabled');
    } else {
      commit.removeAttribute('href');
      commit.setAttribute('aria-disabled', 'true');
    }
  }
}

function measureBodyHeight(el) {
  if (!el) return 0;
  const wasActive = el.classList.contains('is-active');
  el.classList.add('is-measuring');
  el.classList.remove('is-active');
  const h = Math.ceil(el.scrollHeight);
  el.classList.remove('is-measuring');
  el.classList.toggle('is-active', wasActive);
  return h;
}

function setPanelBodyHeight(px, animate) {
  const wrap = $('#panel-body-wrap');
  if (!wrap) return;
  const next = `${Math.max(0, Math.round(px))}px`;
  if (!animate) {
    const prev = wrap.style.transition;
    wrap.style.transition = 'none';
    wrap.style.height = next;
    // force reflow then restore transition
    void wrap.offsetHeight;
    wrap.style.transition = prev || '';
    return;
  }
  wrap.style.height = next;
}

function applyHistoryMaxHeight() {
  const list = $('#history-list');
  const history = $('#panel-history');
  if (!list || !history) return;
  const cap = settingsBodyHeight || measureSettingsBodyHeight();
  if (!cap) {
    list.style.maxHeight = '';
    return;
  }
  // Cap the scrollable list so full history matches settings panel height.
  const toolbar = history.querySelector('.panel-toolbar');
  const chrome = (toolbar ? toolbar.getBoundingClientRect().height : 0) + 32; // padding approx
  const listMax = Math.max(80, cap - chrome);
  list.style.maxHeight = `${Math.round(listMax)}px`;
}

function showPanelBody(kind, animate) {
  const settings = $('#panel-settings');
  const history = $('#panel-history');
  const about = $('#panel-about');
  const title = $('#panel-title');
  const wrap = $('#panel-body-wrap');
  if (!settings || !history || !about || !title || !wrap) return;

  if (kind === 'history') renderHistory();
  if (kind === 'about') renderAboutInfo();

  if (!settingsBodyHeight) measureSettingsBodyHeight();
  applyHistoryMaxHeight();

  const startH = wrap.getBoundingClientRect().height || wrap.offsetHeight || 0;
  const panels = { settings, history, about };
  const targetEl = panels[kind];
  const otherEls = Object.values(panels).filter((el) => el !== targetEl);

  // Measure target natural height (history list already capped).
  for (const el of otherEls) el.classList.remove('is-active');
  targetEl.classList.add('is-measuring');
  targetEl.classList.remove('is-active');
  let endH = Math.ceil(targetEl.scrollHeight);
  targetEl.classList.remove('is-measuring');

  if (kind === 'settings' && endH > 0) settingsBodyHeight = endH;
  if (kind === 'history' && settingsBodyHeight) {
    endH = Math.min(endH, settingsBodyHeight);
  }

  title.textContent = kind === 'settings' ? 'Settings' : kind === 'history' ? 'History' : 'About';
  panelKind = kind;
  setPanelNav(kind);
  const foot = $('#panel-foot');
  if (foot) foot.classList.toggle('hidden', kind !== 'settings');

  // Leave a little slack so the last controls aren't clipped by overflow.
  endH = Math.ceil(endH + 8);

  if (animate && startH > 0) {
    setPanelBodyHeight(startH, false);
    for (const el of otherEls) el.classList.remove('is-active');
    targetEl.classList.add('is-active');
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        setPanelBodyHeight(endH, true);
      });
    });
  } else {
    for (const el of otherEls) el.classList.remove('is-active');
    targetEl.classList.add('is-active');
    setPanelBodyHeight(endH, animate);
  }

  clearTimeout(panelHeightTimer);
  panelHeightTimer = setTimeout(() => {
    // Keep height in sync after fonts/layout settle.
    if (panelKind !== kind) return;
    const live = Math.ceil(targetEl.scrollHeight);
    const capped = kind === 'history' && settingsBodyHeight ? Math.min(live, settingsBodyHeight) : live;
    if (kind === 'settings' && live > 0) settingsBodyHeight = live;
    setPanelBodyHeight(capped, true);
  }, 380);
}

function closePanel() {
  const panel = $('#panel-section');
  const wrap = $('#panel-body-wrap');
  if (wrap) {
    const h = wrap.getBoundingClientRect().height;
    if (h > 0) setPanelBodyHeight(h, false);
    requestAnimationFrame(() => setPanelBodyHeight(0, true));
  }
  if (panel) {
    panel.classList.remove('is-open');
    // Keep in DOM for close animation, then mark hidden.
    clearTimeout(panelHeightTimer);
    panelHeightTimer = setTimeout(() => {
      panel.classList.add('hidden');
      const settings = $('#panel-settings');
      const history = $('#panel-history');
      const about = $('#panel-about');
      settings?.classList.remove('is-active');
      history?.classList.remove('is-active');
      about?.classList.remove('is-active');
      $('#panel-foot')?.classList.add('hidden');
    }, 360);
  }
  panelKind = null;
  setPanelNav(null);
}

function openPanel(kind) {
  const panel = $('#panel-section');
  if (!panel) return;

  const alreadyOpen = panel.classList.contains('is-open');
  panel.classList.remove('hidden');

  if (!alreadyOpen) {
    // Opening from closed: expand shell, then size body.
    showPanelBody(kind, false);
    setPanelBodyHeight(0, false);
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        panel.classList.add('is-open');
        const active = $(`#panel-${kind}`);
        const h = active ? Math.ceil(active.scrollHeight) : 0;
        const end = kind === 'history' && settingsBodyHeight ? Math.min(h || settingsBodyHeight, settingsBodyHeight) : h;
        setPanelBodyHeight(end || settingsBodyHeight || 200, true);
      });
    });
    return;
  }

  // Switching settings ↔ history: animate height + crossfade.
  showPanelBody(kind, true);
}

function openHistory() {
  if (panelKind === 'history' && $('#panel-section')?.classList.contains('is-open')) {
    closePanel();
    return;
  }
  openPanel('history');
}

function openAbout() {
  if (panelKind === 'about' && $('#panel-section')?.classList.contains('is-open')) {
    closePanel();
    return;
  }
  openPanel('about');
}

async function copyCliInstallCommands() {
  const button = $('#copy-cli-install');
  const code = $('#cli-install-commands');
  if (!button || !code) return;
  const value = code.innerText.trim();
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(value);
    } else {
      const field = document.createElement('textarea');
      field.value = value;
      field.style.position = 'fixed';
      field.style.opacity = '0';
      document.body.append(field);
      field.select();
      const copied = document.execCommand('copy');
      field.remove();
      if (!copied) throw new Error('Clipboard copy was unavailable');
    }
    button.replaceChildren(iconEl('check', 16));
    button.title = 'Copied';
    button.setAttribute('aria-label', 'CLI install commands copied');
    window.setTimeout(() => {
      button.replaceChildren(iconEl('copy', 16));
      button.title = 'Copy install commands';
      button.setAttribute('aria-label', 'Copy CLI install commands');
    }, 1400);
  } catch {
    button.title = 'Could not copy';
    button.setAttribute('aria-label', 'Could not copy CLI install commands');
  }
}

function closeHistory() {
  if (panelKind === 'history') closePanel();
}

function openReport(report) {
  state.currentReport = report;
  state.activeHistoryId = report.id;
  renderHistory();
  closePanel();
  $('#live-section').classList.add('hidden');
  renderReport(report);
  const sec = $('#report-section');
  sec.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

// ---------- input detection preview ----------
function detectKind(raw) {
  const s = (raw || '').trim();
  if (!s) return { kind: '', label: 'auto-detect' };
  if (/^git@[A-Za-z0-9.-]+:[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(\.git)?\/?$/.test(s)) {
    return { kind: 'repo', label: 'Git repo' };
  }
  if (/^https?:\/\/\S+$/i.test(s)) {
    try {
      const u = new URL(s);
      const host = u.hostname.toLowerCase().replace(/^www\./, '');
      const segs = u.pathname.split('/').filter(Boolean);
      if (host === 'github.com' && segs.length >= 2) {
        if (segs[2] === 'blob' && segs.length >= 5) return { kind: 'url', label: 'GitHub file' };
        return { kind: 'repo', label: 'GitHub repo' };
      }
      if (['gitlab.com', 'bitbucket.org', 'codeberg.org', 'gitea.com', 'sr.ht'].includes(host) && segs.length >= 2) {
        return { kind: 'repo', label: 'Git repo' };
      }
      return { kind: 'url', label: 'URL / download' };
    } catch {
      return { kind: '', label: 'invalid URL' };
    }
  }
  const lines = s.split('\n').filter((l) => l.trim().length > 0);
  if (s.startsWith('#!') || lines.length > 1 || /^\s*(#|set\s+-|function\s+|export\s+|if\s+|for\s+|while\s+|case\s+)/m.test(s)) {
    return { kind: 'script', label: 'Shell script' };
  }
  return { kind: 'command', label: 'Command' };
}

function updateKindBadge() {
  const badge = $('#input-kind');
  if (!badge) return;
  const raw = $('#scan-input').value;
  const d = detectKind(raw);
  badge.textContent = d.label;
  badge.title = d.kind ? `Detected input kind: ${d.kind}` : '';
}

// ---------- live scan rendering ----------
function phaseStateFor(id) {
  const matches = state.live.phases.filter((p) => p.phase === id);
  if (matches.length === 0) return { status: 'waiting', title: null, detail: null };
  let best = matches[0];
  for (const m of matches) {
    if (m.status === 'error') {
      best = m;
      break;
    }
    if (m.status === 'start') best = m;
    if (m.status === 'done' && best.status !== 'start') best = m;
  }
  // Prefer latest done if nothing is running.
  const latest = matches[matches.length - 1];
  if (latest.status === 'done' || latest.status === 'error') best = latest;
  else if (matches.some((m) => m.status === 'start')) {
    best = matches.filter((m) => m.status === 'start').pop();
  }
  return {
    status: best.status === 'info' ? 'done' : best.status || 'waiting',
    title: best.title,
    detail: best.detail || '',
  };
}

function renderPhases() {
  const list = $('#phase-list');
  if (!list) return;
  list.replaceChildren();

  // Once any real phase has started, show the full pipeline (waiting dots ahead).
  const started = state.live.phases.length > 0;
  const steps = started
    ? PIPELINE_STEPS
    : PIPELINE_STEPS.slice(0, 1);

  for (const step of steps) {
    const st = phaseStateFor(step.id);
    let status = st.status;
    if (status !== 'start' && status !== 'done' && status !== 'error') status = 'waiting';

    const iconWrap = h('span', { class: 'phase-icon' });
    if (status === 'done') iconWrap.append(iconEl('arrow-right', 14));
    else if (status === 'error') iconWrap.append(iconEl('x', 14));
    else iconWrap.append(h('span', { class: 'phase-dot' }));

    const title = st.title || step.title;
    const detail = st.detail || '';
    const open = status === 'start' || status === 'error';

    const item = h('li', { class: `phase-item ${status}` });
    const details = document.createElement('details');
    if (open) details.open = true;
    if (status === 'waiting' && !detail) details.open = false;

    const summary = document.createElement('summary');
    summary.append(
      iconWrap,
      h(
        'div',
        { class: 'phase-summary-text' },
        h('div', { class: 'phase-title', text: title }),
        detail && status !== 'waiting'
          ? h('div', { class: 'phase-detail-preview', text: detail })
          : null,
      ),
    );
    details.append(summary);
    details.append(
      h(
        'div',
        { class: 'phase-body', text: detail || (status === 'waiting' ? 'Waiting…' : 'No extra detail.') },
      ),
    );
    item.append(details);
    list.append(item);
  }
}

function renderLogs() {
  const term = $('#log-terminal');
  term.replaceChildren();
  for (const line of state.live.logs) {
    const lvl = line.level === 'info' ? 'info' : line.level;
    term.append(
      h(
        'span',
        { class: `log-line ${lvl}` },
        h('span', { class: 'log-lvl', text: `[${line.level}]` }),
        line.message,
      ),
    );
  }
  term.scrollTop = term.scrollHeight;
}

function stepElement(step) {
  const badge = step.tool || String(step.kind || 'step').replace('_', ' ');
  return h(
    'div',
    { class: `step step-${step.kind}` },
    h(
      'div',
      { class: 'step-head' },
      h('span', { class: 'step-badge', text: badge }),
      h('span', { text: step.title || '' }),
    ),
    step.detail ? h('div', { class: 'step-detail', text: step.detail }) : null,
    step.output ? h('pre', { class: 'step-output', text: step.output }) : null,
  );
}

function renderAgentStream() {
  const stream = $('#agent-stream');
  stream.replaceChildren();
  if (state.live.steps.length === 0) {
    stream.append(h('div', { class: 'agent-empty', text: 'Waiting for analyst steps…' }));
    return;
  }
  for (const step of state.live.steps) stream.append(stepElement(step));
  stream.scrollTop = stream.scrollHeight;
}

function renderLiveMeta() {
  const meta = $('#live-meta');
  if (!meta) return;
  meta.replaceChildren();
  const sb = state.live.sandbox;
  if (sb) {
    meta.append(
      h('span', {
        text: `sandbox ${String(sb.sandboxId).slice(0, 8)}${sb.provider ? ` · ${sb.provider}` : ''}`,
      }),
    );
  }
  if (state.live.kaboom) {
    meta.append(
      h('span', {
        text: state.live.kaboom.destroyed ? 'sandbox cleaned up' : 'cleanup failed',
      }),
    );
  }
}

function updateLiveStatus() {
  const live = state.live;
  const statusEl = $('#live-status');
  if (statusEl) statusEl.textContent = live.status;
  const pct = Math.max(0, Math.min(100, Math.round(live.percent || 0)));
  const pctEl = $('#live-percent');
  if (pctEl) pctEl.textContent = `${pct}%`;
  const fill = $('#progress-fill');
  if (fill) {
    fill.style.width = `${pct}%`;
    fill.classList.toggle('error', Boolean(live.error));
  }
  const eta = $('#live-eta');
  if (eta) {
    if (live.error) eta.textContent = 'Scan failed';
    else if (live.elapsedMs > 120000) eta.textContent = 'Taking longer than usual — still working';
    else eta.textContent = 'Usually finishes in under 2 minutes';
  }
}

function resetLive() {
  state.live = freshLive();
  renderPhases();
  renderAgentStream();
  renderLogs();
  renderLiveMeta();
  updateLiveStatus();
}

function renderLive() {
  renderPhases();
  renderAgentStream();
  renderLogs();
  renderLiveMeta();
  updateLiveStatus();
}

function showLiveSection() {
  // Analysis takes over — close history/settings if open.
  closePanel();
  const sec = $('#live-section');
  if (!sec) return;
  // Restart entrance animation each scan.
  sec.classList.remove('hidden');
  sec.style.animation = 'none';
  void sec.offsetWidth;
  sec.style.animation = '';
}

function handleEvent(ev) {
  const live = state.live;
  switch (ev.type) {
    case 'phase': {
      if (ev.status === 'start') {
        live.phases.push({ phase: ev.phase, title: ev.title, status: 'start', detail: ev.detail });
      } else {
        let target = null;
        for (let i = live.phases.length - 1; i >= 0; i--) {
          if (live.phases[i].phase === ev.phase && live.phases[i].status === 'start') {
            target = live.phases[i];
            break;
          }
        }
        if (!target) {
          target = { phase: ev.phase, title: ev.title, status: ev.status, detail: ev.detail };
          live.phases.push(target);
        } else {
          target.title = ev.title;
          target.status = ev.status;
          target.detail = ev.detail;
        }
      }
      const range = PHASE_PROGRESS[ev.phase];
      if (range) {
        const target = ev.status === 'start' ? range[0] : range[1];
        live.percent = Math.max(live.percent || 0, target);
      }
      live.status = PHASE_STATUS[ev.phase] || ev.title || 'Working…';
      renderPhases();
      updateLiveStatus();
      break;
    }
    case 'log': {
      live.logs.push({ level: ev.level, message: ev.message });
      if (live.logs.length > 400) live.logs.splice(0, live.logs.length - 400);
      renderLogs();
      break;
    }
    case 'sandbox': {
      live.sandbox = ev;
      renderLiveMeta();
      break;
    }
    case 'agent_step': {
      live.steps.push(ev);
      if (live.steps.length > 250) live.steps.splice(0, live.steps.length - 250);
      renderAgentStream();
      break;
    }
    case 'cost': {
      live.costUsd = ev.costUsd;
      live.elapsedMs = ev.elapsedMs;
      break;
    }
    case 'kaboom': {
      live.kaboom = ev;
      live.status = ev.destroyed ? 'Cleaning up' : 'Finishing up';
      renderLiveMeta();
      updateLiveStatus();
      break;
    }
    case 'error': {
      live.error = ev.message;
      showError(ev.message);
      live.status = 'Scan failed';
      updateLiveStatus();
      break;
    }
    case 'report': {
      state.currentReport = ev.report;
      state.activeHistoryId = ev.report.id;
      live.percent = 100;
      saveHistory(ev.report);
      renderHistory();
      live.status = 'Done';
      $('#live-section').classList.add('hidden');
      renderReport(ev.report);
      try {
        $('#report-section').scrollIntoView({ behavior: 'smooth', block: 'start' });
      } catch {
        // ignore
      }
      break;
    }
    default:
      break;
  }
}

// ---------- scan ----------
function showError(message) {
  const el = $('#scan-error');
  el.textContent = message;
  el.classList.remove('hidden');
}

function clearError() {
  const el = $('#scan-error');
  el.textContent = '';
  el.classList.add('hidden');
}

function setScanning(scanning) {
  state.scanning = scanning;
  const btn = $('#start-scan');
  btn.disabled = scanning;
  btn.replaceChildren();
  if (scanning) {
    btn.append(iconEl('refresh', 18, 'spin'));
  } else {
    btn.append(iconEl('arrow-right', 20));
  }
  btn.setAttribute('aria-label', scanning ? 'Scanning' : 'Scan');
  btn.title = scanning ? 'Scanning…' : 'Scan';
  $('#cancel-scan').classList.toggle('hidden', !scanning);
  if (scanning) {
    showLiveSection();
  }
}

function startTimer() {
  stopTimer();
  state.startedAt = Date.now();
  state.timer = setInterval(() => {
    if (!state.scanning) return;
    state.live.elapsedMs = Math.max(state.live.elapsedMs, Date.now() - state.startedAt);
    updateLiveStatus();
  }, 500);
}

function stopTimer() {
  if (state.timer) {
    clearInterval(state.timer);
    state.timer = null;
  }
}

function buildLlmPayload() {
  const s = state.settings;
  if (!s.llmEnabled) return { llm: null, skipLlm: true };
  const preset = s.llmPreset || 'opencode-zen';
  const defs = presetDefaults(preset);
  let baseUrl = (s.llm?.baseUrl || '').trim();
  let model = (s.llm?.model || '').trim();
  if (defs) {
    baseUrl = defs.baseUrl || baseUrl;
    model = defs.model || model;
  }
  return {
    llm: {
      provider: preset,
      baseUrl,
      model,
      apiKey: (s.llm?.apiKey || '').trim(),
    },
  };
}

function hasComputeKey() {
  return Boolean(state.settings.computeApiKey?.trim() || state.config?.env?.computeKey);
}

function updateKeyGate() {
  const gate = $('#key-gate');
  if (!gate) return;
  if (hasComputeKey()) gate.classList.add('hidden');
}

function showKeyGate() {
  const gate = $('#key-gate');
  if (!gate || hasComputeKey()) return;
  gate.classList.remove('hidden');
  $('#gate-compute-key').focus();
}

function saveGateKey(e) {
  e.preventDefault();
  const input = $('#gate-compute-key');
  const status = $('#gate-status');
  const key = input.value.trim();
  if (!key) {
    status.textContent = 'Paste a key first.';
    status.className = 'field-hint err';
    input.focus();
    return;
  }
  state.settings.computeApiKey = key;
  persistSettings();
  renderConfigPills();
  updateKeyGate();
  clearError();
  status.textContent = 'Stored in this browser.';
  status.className = 'field-hint';
  input.value = '';
  $('#scan-input').focus();
}

function autoGrowInput() {
  const input = $('#scan-input');
  const composer = input.closest('.composer');
  if (!input || !composer) return;
  input.style.height = 'auto';
  const next = Math.min(Math.max(input.scrollHeight, 24), 180);
  input.style.height = `${next}px`;
  composer.classList.toggle('multiline', next > 40);
}

async function startScan() {
  if (state.scanning) return;
  clearError();
  const raw = $('#scan-input').value.trim();
  if (!raw) {
    showError('Paste something first.');
    $('#scan-input').focus();
    return;
  }
  if (!hasComputeKey()) {
    showKeyGate();
    return;
  }

  state.currentReport = null;
  state.activeHistoryId = null;
  renderHistory();
  $('#report-section').classList.add('hidden');
  resetLive();
  setScanning(true);
  startTimer();
  state.abort = new AbortController();

  const payload = {
    input: raw,
    computeApiKey: state.settings.computeApiKey.trim(),
    computeBaseUrl: (state.settings.computeBaseUrl || '').trim() || undefined,
    harness: state.settings.agentHarness && state.settings.llmEnabled ? 'opencode' : 'off',
    ...buildLlmPayload(),
  };

  try {
    const res = await fetch('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: state.abort.signal,
    });
    if (!res.ok) {
      let msg = `Request failed (${res.status})`;
      try {
        const data = await res.json();
        if (data?.error) msg = data.error;
      } catch {
        // ignore
      }
      throw new Error(msg);
    }
    if (!res.body) throw new Error('Streaming is not supported by this browser.');
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    let sawReport = false;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let idx;
      while ((idx = buffer.indexOf('\n')) >= 0) {
        const line = buffer.slice(0, idx).trim();
        buffer = buffer.slice(idx + 1);
        if (!line || line.startsWith(':')) continue;
        let ev;
        try {
          ev = JSON.parse(line);
        } catch {
          continue;
        }
        if (ev.type === 'report') sawReport = true;
        handleEvent(ev);
      }
    }
    const tail = (buffer + decoder.decode()).trim();
    if (tail && !tail.startsWith(':')) {
      try {
        const ev = JSON.parse(tail);
        if (ev.type === 'report') sawReport = true;
        handleEvent(ev);
      } catch {
        // ignore partial line
      }
    }
    if (!sawReport && !state.live.error) {
      state.live.status = 'Scan ended without a report';
      updateLiveStatus();
    }
  } catch (e) {
    if (e?.name === 'AbortError') {
      state.live.status = 'Scan cancelled — sandbox is being destroyed';
      state.live.logs.push({ level: 'warn', message: 'Scan cancelled by user. Destroying sandbox…' });
      renderLogs();
      updateLiveStatus();
      showError('Scan cancelled. The sandbox is being destroyed.');
    } else {
      const msg = e?.message || 'Scan failed';
      state.live.error = msg;
      showError(msg);
      state.live.status = 'Scan failed';
      updateLiveStatus();
    }
  } finally {
    setScanning(false);
    stopTimer();
    state.abort = null;
    updateLiveStatus();
  }
}

function cancelScan() {
  if (state.abort) state.abort.abort();
}

// ---------- report rendering ----------
function table(headers, rows, opts = {}) {
  return h(
    'div',
    { class: 'table-wrap' },
    h(
      'table',
      { class: 'data-table' },
      h('thead', {}, h('tr', {}, headers.map((hd) => h('th', { text: hd })))),
      h(
        'tbody',
        {},
        rows.map((cells) =>
          h(
            'tr',
            {},
            cells.map((cell, i) => {
              if (cell instanceof Node) return h('td', {}, cell);
              return h('td', { class: opts.mono?.includes(i) ? 'mono' : '' }, cell);
            }),
          ),
        ),
      ),
    ),
  );
}

function pathChips(paths, cls = '') {
  return h(
    'div',
    { class: 'path-list' },
    paths.map((p) => h('span', { class: `path-chip ${cls}`, text: p })),
  );
}

function emptyNote(text, good = false) {
  return h('div', { class: `empty-note${good ? ' good' : ''}`, text });
}

const PERSIST_RX = /(\.bashrc|\.bash_profile|\.profile|\.zshrc|\.zprofile|autostart|systemd|authorized_keys|crontab|cron|rc\.local|profile\.d)/;

function checklistForReport(report) {
  const inds = report.indicators || [];
  const net = report.network || {};
  const files = report.files || {};
  const runs = report.processes?.runs || [];
  const items = [];
  const add = (status, label, detail = '') => items.push({ status, label, detail });
  const titles = (list) => Array.from(new Set(list.map((i) => i.title))).join(' · ');
  const sevHigh = (i) => i.severity === 'critical' || i.severity === 'high';

  const ran = runs.length > 0;
  add(
    ran ? 'ok' : 'warn',
    ran ? 'Ran in a disposable sandbox' : 'Not executed',
    ran ? `${runs.length} command${runs.length === 1 ? '' : 's'} monitored` : 'Nothing ran, so the result is uncertain',
  );

  const reads = files.sensitiveReads || [];
  const dataInds = inds.filter((i) => i.category === 'data' || i.category === 'exfil');
  if (reads.length > 0 || dataInds.some(sevHigh)) {
    add('bad', 'Sensitive files or credentials accessed', titles(dataInds) || `${reads.length} sensitive file${reads.length === 1 ? '' : 's'} read`);
  } else if (dataInds.length > 0) {
    add('warn', 'Touched sensitive-looking files', titles(dataInds));
  } else {
    add('ok', 'No sensitive files read');
  }

  const leaks = net.canaryLeaks || [];
  const uploads = net.uploads || [];
  const netInds = inds.filter((i) => i.category === 'network');
  if (leaks.length > 0) {
    add('bad', 'Leaked planted credentials', `${leaks.length} leak${leaks.length === 1 ? '' : 's'} detected`);
  } else if (uploads.length > 0) {
    add('bad', 'Uploaded data to a remote server', `${uploads.length} upload${uploads.length === 1 ? '' : 's'}`);
  } else if (netInds.some(sevHigh)) {
    add('bad', 'Suspicious network activity', titles(netInds));
  } else if (netInds.length > 0) {
    add('warn', 'Connected to unknown hosts', titles(netInds));
  } else {
    add('ok', 'No suspicious network activity');
  }

  const persist = inds.filter((i) => i.category === 'persistence');
  const impact = inds.filter((i) => i.category === 'impact');
  const fsInds = inds.filter((i) => i.category === 'filesystem');
  if (persist.length > 0 || impact.some(sevHigh)) {
    add('bad', 'Changed system files', titles([...persist, ...impact]));
  } else if (impact.length > 0 || fsInds.length > 0) {
    add('warn', 'Touched files outside the workspace', titles([...impact, ...fsInds]));
  } else {
    add('ok', 'No system files changed');
  }

  const codeCats = new Set(['execution', 'obfuscation', 'privilege', 'evasion', 'recon']);
  const codeInds = inds.filter((i) => codeCats.has(i.category));
  if (codeInds.some(sevHigh)) {
    add('bad', 'Suspicious code detected', titles(codeInds));
  } else if (codeInds.length > 0) {
    add('warn', 'Some risky patterns found', titles(codeInds));
  } else {
    add('ok', 'No suspicious code patterns');
  }

  return items;
}

function renderReport(report) {
  const root = $('#report-section');
  root.replaceChildren();
  root.classList.remove('hidden');
  const v = report.verdict || 'inconclusive';
  const ui = VERDICT_UI[v] || VERDICT_UI.inconclusive;

  // ----- top verdict card -----
  const rawInput = report.input?.raw || '';
  const top = h(
    'div',
    { class: `report-hero ${v}` },
    h(
      'div',
      { class: 'report-eyebrow' },
      h('span', { class: `verdict-badge ${v}`, text: ui.label }),
      h('span', { class: 'report-input', text: truncate(rawInput.replace(/\s+/g, ' '), 140), title: rawInput }),
    ),
    h('h2', { class: 'report-headline', text: report.headline || '' }),
  );
  root.append(top);

  // ----- minimal checklist -----
  const checks = checklistForReport(report);
  const checkCard = h(
    'div',
    { class: 'card checklist-card' },
    h(
      'ul',
      { class: 'checklist' },
      checks.map((c) =>
        h(
          'li',
          { class: `check-item ${c.status}` },
          (() => {
            const ic = h('span', { class: 'check-icon' });
            ic.append(
              iconEl(c.status === 'bad' ? 'x' : c.status === 'warn' ? 'alert-triangle' : 'check', 14),
            );
            return ic;
          })(),
          h(
            'div',
            { class: 'check-body' },
            h('div', { class: 'check-label', text: c.label }),
            c.detail ? h('div', { class: 'check-detail', text: truncate(c.detail, 180) }) : null,
          ),
        ),
      ),
    ),
  );
  root.append(checkCard);

  // ----- indicators -----
  const indicators = report.indicators || [];
  const indCard = h('div', { class: 'card report-card' }, h('h3', { text: 'All findings' }));
  if (indicators.length === 0) {
    indCard.append(
      emptyNote(
        v === 'inconclusive'
          ? 'No indicators found, but the artifact was not successfully executed — treat as unknown.'
          : 'No malicious indicators triggered during static inspection or the monitored run.',
        v !== 'inconclusive',
      ),
    );
  } else {
    const wrap = h('div', { class: 'indicators' });
    for (const ind of indicators) {
      wrap.append(
        h(
          'div',
          { class: `indicator ${ind.severity}` },
          h(
            'div',
            { class: 'indicator-head' },
            h('span', { class: `sev-chip ${ind.severity}`, text: ind.severity }),
            h('span', { class: 'indicator-title', text: ind.title }),
            h('span', { class: 'tag', text: ind.category }),
          ),
          h('div', { class: 'indicator-desc', text: ind.description }),
          ind.evidence && ind.evidence.length
            ? h('ul', { class: 'evidence-list' }, ind.evidence.map((e) => h('li', { text: e })))
            : null,
        ),
      );
    }
    indCard.append(wrap);
  }

  // ----- tabs -----
  const net = report.network || {};
  const files = report.files || {};
  const procs = report.processes || {};
  const agent = report.agent || {};
  const st = report.static || {};

  const netCount =
    (net.endpoints?.length || 0) + (net.uploads?.length || 0) + (net.canaryLeaks?.length || 0) + (net.dnsQueries?.length || 0);
  const fileCount =
    (files.sensitiveReads?.length || 0) +
    (files.systemNew?.length || 0) +
    (files.systemModified?.length || 0) +
    (files.deleted?.length || 0) +
    (files.fileWrites?.length || 0);
  const runCount = procs.runs?.length || 0;
  const staticCount = (st.patterns?.length || 0) + (st.urls?.length || 0);

  const tabs = [
    { id: 'network', label: 'Network', count: netCount },
    { id: 'files', label: 'Files', count: fileCount },
    { id: 'runs', label: 'Runs & processes', count: runCount },
    { id: 'analyst', label: 'Analyst', count: (agent.observations?.length || 0) + (report.harness?.transcript ? 1 : 0) },
    { id: 'static', label: 'Static scan', count: staticCount },
    { id: 'logs', label: 'Raw logs', count: 0 },
  ];

  let defaultTab = 'network';
  if (netCount === 0 && fileCount > 0) defaultTab = 'files';
  else if (netCount === 0 && fileCount === 0 && runCount > 0) defaultTab = 'runs';
  else if (netCount === 0 && fileCount === 0 && runCount === 0 && staticCount > 0) defaultTab = 'static';
  state.reportTab = defaultTab;

  const tabBar = h('div', { class: 'tabs', role: 'tablist' });
  const panels = {};
  for (const t of tabs) {
    const btn = h(
      'button',
      {
        class: `tab-btn${t.id === state.reportTab ? ' active' : ''}`,
        type: 'button',
        role: 'tab',
        onClick: () => {
          state.reportTab = t.id;
          tabBar.querySelectorAll('.tab-btn').forEach((b) => b.classList.toggle('active', b.dataset.tab === t.id));
          for (const [id, panel] of Object.entries(panels)) panel.classList.toggle('hidden', id !== t.id);
        },
      },
      t.label,
      t.count > 0 ? h('span', { class: 'count', text: String(t.count) }) : null,
    );
    btn.dataset.tab = t.id;
    tabBar.append(btn);
  }

  // network panel
  const netPanel = h('div', { class: 'tab-panel' });
  if ((net.canaryLeaks || []).length > 0) {
    netPanel.append(h('div', { class: 'subhead', text: `Canary secret leaks (${net.canaryLeaks.length})` }));
    netPanel.append(
      table(
        ['Token', 'Destination', 'Proto', 'Snippet'],
        net.canaryLeaks.map((c) => [
          h('span', { class: 'tag danger', text: c.token }),
          `${c.hosts?.[0] ? c.hosts[0] + ' ' : ''}(${c.dst_ip}:${c.dst_port})`,
          c.proto || 'tcp',
          h('span', { class: 'mono', text: truncate(c.snippet || '', 140) }),
        ]),
        { mono: [1] },
      ),
    );
  }
  if ((net.uploads || []).length > 0) {
    netPanel.append(h('div', { class: 'subhead', text: `Data uploads (${net.uploads.length})` }));
    netPanel.append(
      table(
        ['Method', 'Host', 'Path', 'Bytes', 'Preview'],
        net.uploads.map((u) => [
          u.method,
          u.host || u.hosts?.[0] || u.dst_ip,
          h('span', { class: 'mono', text: u.path || '' }),
          fmtBytes(u.bytes),
          h('span', { class: 'mono', text: truncate((u.snippet || '').replace(/\s+/g, ' '), 90) }),
        ]),
        { mono: [1] },
      ),
    );
  }
  if ((net.endpoints || []).length > 0) {
    netPanel.append(h('div', { class: 'subhead', text: `Endpoints contacted (${net.endpoints.length})` }));
    netPanel.append(
      table(
        ['Host', 'IP', 'Port / proto', 'Sent', 'Received', 'Tags'],
        net.endpoints.map((e) => [
          (e.hosts || []).length ? e.hosts.map((host) => h('span', { class: 'tag', text: host })) : h('span', { class: 'empty-note', text: 'unknown host' }),
          h('span', { class: 'mono', text: e.ip }),
          `${e.port}/${e.proto}`,
          fmtBytes(e.outbound_bytes || 0),
          fmtBytes(e.inbound_bytes || 0),
          e.private ? h('span', { class: 'tag warn', text: 'private' }) : h('span', { class: 'tag', text: 'external' }),
        ]),
        { mono: [1] },
      ),
    );
  }
  if ((net.http || []).length > 0) {
    netPanel.append(h('div', { class: 'subhead', text: `HTTP requests (${net.http.length})` }));
    netPanel.append(
      table(
        ['Method', 'Host', 'Path', 'Bytes'],
        net.http.map((r) => [
          r.method,
          r.host || r.dst_ip,
          h('span', { class: 'mono', text: r.path || '' }),
          fmtBytes(r.content_length || r.body_bytes || 0),
        ]),
        { mono: [1] },
      ),
    );
  }
  if ((net.dnsQueries || []).length > 0) {
    netPanel.append(h('div', { class: 'subhead', text: `DNS queries (${net.dnsQueries.length})` }));
    netPanel.append(pathChips(net.dnsQueries));
  }
  if (netCount === 0) netPanel.append(emptyNote('No outbound network activity was captured.'));

  // files panel
  const filePanel = h('div', { class: 'tab-panel' });
  const reads = files.sensitiveReads || [];
  filePanel.append(h('div', { class: 'subhead', text: `Sensitive files read (${reads.length})` }));
  if (reads.length === 0) {
    filePanel.append(emptyNote('No planted credential files were read.', true));
  } else {
    filePanel.append(
      table(
        ['Path', 'What it is', 'Run', 'Status'],
        reads.map((r) => [
          h('span', { class: 'mono', text: r.path }),
          r.reason,
          r.run ? `#${r.run}` : '—',
          r.success === false ? h('span', { class: 'tag', text: 'failed' }) : h('span', { class: 'tag danger', text: 'opened' }),
        ]),
        { mono: [0] },
      ),
    );
  }
  const sysMod = files.systemModified || [];
  if (sysMod.length > 0) {
    filePanel.append(h('div', { class: 'subhead', text: `Modified outside workspace (${sysMod.length})` }));
    filePanel.append(
      h(
        'div',
        { class: 'path-list' },
        sysMod.map((p) => h('span', { class: `path-chip ${PERSIST_RX.test(p) ? 'danger' : 'warn'}`, text: p })),
      ),
    );
  }
  const sysNew = files.systemNew || [];
  if (sysNew.length > 0) {
    filePanel.append(h('div', { class: 'subhead', text: `Created outside workspace (${sysNew.length})` }));
    filePanel.append(
      h(
        'div',
        { class: 'path-list' },
        sysNew.map((p) => {
          const suspicious = /(stolen|exfil|dump|loot|creds|secret|token|cookie|wallet|history|key)/i.test(p);
          return h('span', { class: `path-chip ${suspicious ? 'warn' : ''}`, text: p });
        }),
      ),
    );
  }
  const deleted = files.deleted || [];
  if (deleted.length > 0) {
    filePanel.append(h('div', { class: 'subhead', text: `Deleted files (${deleted.length})` }));
    filePanel.append(pathChips(deleted, 'danger'));
  }
  const fw = files.fileWrites || [];
  if (fw.length > 0) {
    filePanel.append(h('div', { class: 'subhead', text: `File writes, deletes & chmod (${fw.length})` }));
    filePanel.append(
      table(
        ['Operation', 'Path', 'Run'],
        fw.slice(0, 80).map((w) => [
          h('span', { class: 'tag', text: w.op || 'write' }),
          h('span', { class: 'mono', text: w.path }),
          w.run ? `#${w.run}` : '—',
        ]),
        { mono: [1] },
      ),
    );
  }
  const wsNew = files.workspaceNew || [];
  const wsMod = files.workspaceModified || [];
  if (wsNew.length > 0 || wsMod.length > 0) {
    filePanel.append(h('div', { class: 'subhead', text: 'Workspace changes' }));
    if (wsNew.length) filePanel.append(h('div', { class: 'footnote', text: `Created: ${wsNew.join(', ')}` }));
    if (wsMod.length) filePanel.append(h('div', { class: 'footnote', text: `Modified: ${wsMod.join(', ')}` }));
  }
  if (fileCount === 0) filePanel.append(emptyNote('No file changes or sensitive reads were observed.', true));

  // runs panel
  const runPanel = h('div', { class: 'tab-panel' });
  const runs = procs.runs || [];
  if (runs.length === 0) {
    runPanel.append(emptyNote('No monitored commands were executed.'));
  } else {
    for (const run of runs) {
      const exitBad = run.exit_code !== 0;
      const block = h(
        'div',
        { class: 'run-block' },
        h(
          'div',
          { class: 'run-head' },
          h('span', { class: 'run-cmd', text: `#${run.n}  ${run.command}` }),
          h('span', { class: `run-exit${exitBad ? ' bad' : ''}`, text: `exit ${run.exit_code}${run.timeout_s ? ` · timeout ${run.timeout_s}s` : ''}` }),
        ),
      );
      if (run.stdout) block.append(h('pre', { class: 'run-io', text: truncate(run.stdout, 4000) }));
      if (run.stderr) block.append(h('pre', { class: 'run-io stderr', text: truncate(run.stderr, 2000) }));
      if (!run.stdout && !run.stderr) block.append(h('pre', { class: 'run-io', text: '(no output)' }));
      runPanel.append(block);
    }
  }
  const execs = procs.execs || [];
  if (execs.length > 0) {
    runPanel.append(h('div', { class: 'subhead', text: `Processes executed (${execs.length})` }));
    runPanel.append(
      table(
        ['Binary', 'Arguments', 'Run'],
        execs.slice(0, 80).map((e) => [h('span', { class: 'mono', text: e.path }), h('span', { class: 'mono', text: truncate(e.argv || '', 160) }), e.run ? `#${e.run}` : '—']),
        { mono: [0] },
      ),
    );
  }

  // analyst panel
  const analystPanel = h('div', { class: 'tab-panel' });
  analystPanel.append(
    h(
      'div',
      { class: 'footnote' },
      agent.mode === 'llm'
        ? `Analyst agent ran with ${agent.model || 'LLM'}. Observations are shown for context; the verdict is computed from hard evidence and static rules.`
        : agent.mode === 'harness'
          ? `A coding agent (OpenCode${report.harness?.version ? ` ${report.harness.version}` : ''}) explored and ran the project inside the sandbox using ${report.harness?.model || 'your LLM'}. Its commands were monitored; the verdict comes from observed evidence.`
          : agent.mode === 'deterministic'
            ? 'LLM analyst was not used. Deterministic probes executed the artifact and a rule-based engine produced this report.'
            : 'No analyst agent ran.',
    ),
  );
  const harnessRun = report.harness;
  if (harnessRun && harnessRun.status !== 'off') {
    analystPanel.append(h('div', { class: 'subhead', text: 'Coding agent in sandbox' }));
    const metaBits = [
      `status: ${harnessRun.status}`,
      harnessRun.model ? `model: ${harnessRun.model}` : '',
      harnessRun.endpoint ? `endpoint: ${harnessRun.endpoint}` : '',
      harnessRun.exitCode !== undefined ? `exit ${harnessRun.exitCode}` : '',
    ].filter(Boolean);
    analystPanel.append(h('div', { class: 'footnote', text: metaBits.join(' · ') }));
    if (harnessRun.error) {
      analystPanel.append(h('div', { class: 'error-banner', text: `Coding agent: ${harnessRun.error}` }));
    }
    if (harnessRun.note) {
      analystPanel.append(h('div', { class: 'footnote warn-note', text: harnessRun.note }));
    }
    if ((harnessRun.commands || []).length > 0) {
      analystPanel.append(h('div', { class: 'subhead', text: `Agent commands (${harnessRun.commands.length})` }));
      analystPanel.append(
        table(
          ['Binary', 'Arguments'],
          harnessRun.commands
            .slice(0, 80)
            .map((c) => [h('span', { class: 'mono', text: c.path }), h('span', { class: 'mono', text: truncate(c.argv || '', 180) })]),
          { mono: [0] },
        ),
      );
    }
    if (harnessRun.transcript) {
      analystPanel.append(h('div', { class: 'subhead', text: 'Agent report' }));
      analystPanel.append(h('pre', { class: 'code-block', text: truncate(harnessRun.transcript, 12000) }));
    }
    if (harnessRun.mission) {
      const fold = h('details', { class: 'fold' }, h('summary', { text: 'Agent mission prompt' }));
      fold.append(h('pre', { class: 'code-block', text: harnessRun.mission }));
      analystPanel.append(fold);
    }
  }
  if (agent.error) {
    analystPanel.append(h('div', { class: 'error-banner', text: `Agent note: ${agent.error}` }));
  }
  if (agent.notes) {
    analystPanel.append(h('div', { class: 'subhead', text: 'Analyst notes' }));
    analystPanel.append(h('p', { class: 'agent-notes', text: agent.notes }));
  }
  if ((agent.observations || []).length > 0) {
    analystPanel.append(h('div', { class: 'subhead', text: 'Observations' }));
    analystPanel.append(h('ul', { class: 'obs-list' }, agent.observations.map((o) => h('li', { text: o }))));
  }
  if ((agent.testsPerformed || []).length > 0) {
    analystPanel.append(h('div', { class: 'subhead', text: 'Tests performed' }));
    analystPanel.append(pathChips(agent.testsPerformed));
  }
  if ((agent.transcript || []).length > 0) {
    analystPanel.append(h('div', { class: 'subhead', text: `Transcript (${agent.transcript.length} steps)` }));
    const stream = h('div', { class: 'agent-stream', style: { maxHeight: '560px' } });
    for (const step of agent.transcript) stream.append(stepElement(step));
    analystPanel.append(stream);
  }
  if ((report.timeline || []).length > 0) {
    const fold = h('details', { class: 'fold' }, h('summary', { text: `Scan timeline (${report.timeline.length} events)` }));
    for (const t of report.timeline) {
      fold.append(h('div', { class: 'static-match' }, h('span', { class: 'loc', text: new Date(t.at).toLocaleTimeString() }), `${t.phase}: ${t.title}${t.detail ? ` — ${t.detail}` : ''}`));
    }
    analystPanel.append(fold);
  }
  if (agent.mode !== 'llm' && agent.mode !== 'harness' && (agent.transcript || []).length === 0 && !agent.notes) {
    analystPanel.append(emptyNote('No analyst transcript was recorded.'));
  }

  // static panel
  const staticPanel = h('div', { class: 'tab-panel' });
  staticPanel.append(
    h(
      'div',
      { class: 'footnote' },
      `Static scan: ${st.total_files ?? 0} file${st.total_files === 1 ? '' : 's'} · ${fmtBytes(st.total_bytes || 0)} · kind: ${st.primary_kind || 'unknown'}${
        (st.suggested_steps || []).length ? ` · suggested: ${st.suggested_steps.join(' ; ')}` : ''
      }`,
    ),
  );
  const patterns = st.patterns || [];
  staticPanel.append(h('div', { class: 'subhead', text: `Code patterns (${patterns.length})` }));
  if (patterns.length === 0) {
    staticPanel.append(emptyNote('No suspicious code patterns matched.', true));
  } else {
    for (const pat of patterns) {
      const block = h(
        'div',
        { class: 'indicator', style: { marginBottom: '8px' } },
        h(
          'div',
          { class: 'indicator-head' },
          h('span', { class: `sev-chip ${pat.severity}`, text: pat.severity }),
          h('span', { class: 'indicator-title', text: pat.description }),
          h('span', { class: 'tag', text: pat.id }),
        ),
      );
      for (const m of pat.matches || []) {
        block.append(
          h(
            'div',
            { class: 'static-match' },
            h('span', { class: 'loc', text: `${m.file}:${m.line}` }),
            m.text,
          ),
        );
      }
      staticPanel.append(block);
    }
  }
  if ((st.files || []).length > 0) {
    const fold = h('details', { class: 'fold' }, h('summary', { text: `Files inspected (${st.files.length})` }));
    fold.append(
      table(
        ['Path', 'Size', 'Kind', 'Lines'],
        st.files.slice(0, 150).map((f) => [h('span', { class: 'mono', text: f.path }), fmtBytes(f.size), f.kind, f.lines || '—']),
        { mono: [0] },
      ),
    );
    staticPanel.append(fold);
  }
  if ((st.urls || []).length > 0) {
    const fold = h('details', { class: 'fold' }, h('summary', { text: `URLs found in source (${st.urls.length})` }));
    for (const u of st.urls.slice(0, 80)) {
      fold.append(h('div', { class: 'static-match' }, h('span', { class: 'loc', text: u.file }), u.url));
    }
    staticPanel.append(fold);
  }
  if ((st.ip_addresses || []).length > 0) {
    const fold = h('details', { class: 'fold' }, h('summary', { text: `IP addresses found in source (${st.ip_addresses.length})` }));
    for (const entry of st.ip_addresses.slice(0, 80)) {
      fold.append(h('div', { class: 'static-match' }, h('span', { class: 'loc', text: `${entry.file}:${entry.line}` }), entry.ip));
    }
    staticPanel.append(fold);
  }
  const previews = st.previews || {};
  const previewKeys = Object.keys(previews);
  if (previewKeys.length > 0) {
    const fold = h('details', { class: 'fold' }, h('summary', { text: `File previews (${previewKeys.length})` }));
    for (const k of previewKeys) {
      fold.append(h('div', { class: 'subhead', text: k }));
      fold.append(h('pre', { class: 'code-block', text: previews[k] }));
    }
    staticPanel.append(fold);
  }
  if (st.readme) {
    const fold = h('details', { class: 'fold' }, h('summary', { text: 'README excerpt' }));
    fold.append(h('pre', { class: 'code-block', text: st.readme }));
    staticPanel.append(fold);
  }

  // logs panel
  const logsPanel = h('div', { class: 'tab-panel' });
  const logs = report.logs || {};
  let hasLog = false;
  if (logs.evidenceJson) {
    hasLog = true;
    let pretty = logs.evidenceJson;
    try {
      pretty = JSON.stringify(JSON.parse(logs.evidenceJson), null, 2);
    } catch {
      // keep raw
    }
    const fold = h('details', { class: 'fold' }, h('summary', { text: 'Evidence JSON' }));
    fold.append(h('pre', { class: 'code-block', text: truncate(pretty, 60_000) }));
    logsPanel.append(fold);
  }
  if (logs.straceExcerpt) {
    hasLog = true;
    const fold = h('details', { class: 'fold' }, h('summary', { text: 'strace excerpt (run #1)' }));
    fold.append(h('pre', { class: 'code-block', text: logs.straceExcerpt }));
    logsPanel.append(fold);
  }
  if (logs.tcpdumpLog) {
    hasLog = true;
    const fold = h('details', { class: 'fold' }, h('summary', { text: 'tcpdump log' }));
    fold.append(h('pre', { class: 'code-block', text: logs.tcpdumpLog }));
    logsPanel.append(fold);
  }
  if (!hasLog) logsPanel.append(emptyNote('No raw logs were captured.'));

  panels.network = netPanel;
  panels.files = filePanel;
  panels.runs = runPanel;
  panels.analyst = analystPanel;
  panels.static = staticPanel;
  panels.logs = logsPanel;
  for (const [id, panel] of Object.entries(panels)) {
    panel.classList.toggle('hidden', id !== state.reportTab);
  }

  const advanced = h('details', { class: 'advanced-report' }, h('summary', { text: 'Advanced details' }));
  if (report.summary) {
    advanced.append(
      h('div', { class: 'advanced-section' }, h('div', { class: 'subhead', text: 'Summary' }), h('p', { class: 'agent-notes', text: report.summary })),
    );
  }
  advanced.append(indCard);
  advanced.append(h('div', { class: 'card report-card' }, tabBar, ...Object.values(panels)));
  advanced.append(h('div', { class: 'footnote', text: 'Verdicts are heuristic — a safe result is not a guarantee.' }));
  root.append(advanced);
}

// ---------- settings modal ----------
let configLoaded = false;

async function loadConfig() {
  try {
    const res = await fetch('/api/config');
    if (res.ok) {
      const cfg = await res.json();
      state.config = cfg;
      if (cfg.presets && Object.keys(cfg.presets).length > 0) state.presets = cfg.presets;
      renderAboutInfo();
    }
  } catch {
    // keep fallbacks
  }
  configLoaded = true;
  populatePresets();
  renderConfigPills();
  updateKeyGate();
}

function populatePresets() {
  const sel = $('#llm-preset');
  if (!sel) return;
  sel.replaceChildren();
  for (const [id, p] of Object.entries(state.presets)) {
    sel.append(h('option', { value: id, text: p.label || id }));
  }
  sel.append(h('option', { value: 'off', text: 'Off — deterministic probes only' }));
}

function updateLlmFieldsForPreset(presetId, fillDefaults) {
  const hint = $('#llm-hint');
  const base = $('#llm-base');
  const model = $('#llm-model');
  const key = $('#llm-key');
  const extra = $('#llm-extra');
  const off = presetId === 'off';
  const custom = presetId === 'custom';
  base.disabled = off;
  model.disabled = off;
  key.disabled = off;
  if (extra) extra.classList.toggle('hidden', off || !custom);
  if (off) {
    hint.textContent = 'Deterministic probes only.';
    syncHarnessToggle();
    return;
  }
  const p = state.presets[presetId];
  if (p) {
    // Non-custom presets always pin hidden base/model to the catalog (avoids stale saved models).
    if (presetId !== 'custom' && (fillDefaults || true)) {
      base.value = p.baseUrl || '';
      model.value = p.model || '';
    } else if (fillDefaults && presetId === 'custom') {
      // leave custom fields alone unless empty
      if (!base.value && p.baseUrl) base.value = p.baseUrl;
      if (!model.value && p.model) model.value = p.model;
    }
    const bits = [];
    if (p.hint) bits.push(p.hint);
    if (presetId !== 'custom' && p.model) bits.push(`Model: ${p.model}`);
    hint.textContent = bits.join(' ');
  }
  syncHarnessToggle();
}

function syncHarnessToggle() {
  const box = $('#agent-harness');
  const hint = $('#agent-harness-hint');
  if (!box) return;
  const off = $('#llm-preset')?.value === 'off';
  box.disabled = off;
  if (hint) {
    hint.textContent = off
      ? 'Turn on an LLM analyst first — the coding agent needs a model to drive it.'
      : 'Experimental. Installs OpenCode in the sandbox and lets it explore, set up, and run the project.';
  }
}

function setSecretVisibility(input, btn, visible) {
  input.type = visible ? 'text' : 'password';
  btn.classList.toggle('is-visible', visible);
  const label = visible ? 'Hide API key' : 'Show API key';
  btn.setAttribute('aria-label', label);
  btn.title = label;
}

function openSettings() {
  if (panelKind === 'settings' && $('#panel-section')?.classList.contains('is-open')) {
    closePanel();
    return;
  }
  const s = state.settings;
  $('#set-compute-key').value = s.computeApiKey || '';
  const preset = s.llmEnabled ? s.llmPreset || 'opencode-zen' : 'off';
  const sel = $('#llm-preset');
  sel.value = preset;
  if (sel.value !== preset) sel.value = 'custom';
  $('#llm-base').value = s.llm?.baseUrl || '';
  $('#llm-model').value = s.llm?.model || '';
  $('#llm-key').value = s.llm?.apiKey || '';
  const harnessBox = $('#agent-harness');
  if (harnessBox) harnessBox.checked = Boolean(s.agentHarness);
  setSecretVisibility($('#set-compute-key'), $('#toggle-compute-key'), false);
  setSecretVisibility($('#llm-key'), $('#toggle-llm-key'), false);
  // Pin catalog presets to current defaults (fixes stale Groq llama ids in localStorage).
  updateLlmFieldsForPreset(sel.value, sel.value !== 'custom');
  resetTestButton($('#validate-key'), $('#validate-key-status'));
  resetTestButton($('#test-llm'), $('#test-llm-status'));
  openPanel('settings');
  requestAnimationFrame(() => {
    if (panelKind !== 'settings') return;
    settingsBodyHeight = 0;
    measureSettingsBodyHeight();
    applyHistoryMaxHeight();
    const body = $('#panel-settings');
    if (body) setPanelBodyHeight(Math.ceil(body.scrollHeight), true);
    $('#set-compute-key')?.focus();
  });
}

function closeSettings() {
  if (panelKind === 'settings') closePanel();
}

function saveSettingsFromModal() {
  const preset = $('#llm-preset').value;
  const enabled = preset !== 'off';
  // Re-apply preset defaults so hidden fields can't save a stale model id.
  if (enabled && preset !== 'custom') updateLlmFieldsForPreset(preset, true);
  const defs = enabled ? presetDefaults(preset) : null;
  const llm = {
    provider: enabled ? preset : state.settings.llmPreset || 'opencode-zen',
    baseUrl: defs?.baseUrl || $('#llm-base').value.trim(),
    model: defs?.model || $('#llm-model').value.trim(),
    apiKey: $('#llm-key').value.trim(),
  };
  state.settings = {
    computeApiKey: $('#set-compute-key').value.trim(),
    computeBaseUrl: state.settings.computeBaseUrl || '',
    llmEnabled: enabled,
    llmPreset: enabled ? preset : state.settings.llmPreset || 'opencode-zen',
    agentHarness: enabled && Boolean($('#agent-harness')?.checked),
    llm,
  };
  persistSettings();
  renderConfigPills();
  updateKeyGate();
  closeSettings();
}

function resetTestButton(btn, status) {
  if (btn) {
    btn.disabled = false;
    btn.textContent = 'Validate';
    btn.classList.remove('is-ok', 'is-err', 'is-busy');
  }
  if (status) {
    status.textContent = '';
    status.className = 'status-text';
  }
}

function setTestButtonBusy(btn, status) {
  if (status) {
    status.textContent = '';
    status.className = 'status-text';
  }
  if (!btn) return;
  btn.disabled = true;
  btn.textContent = '…';
  btn.classList.remove('is-ok', 'is-err');
  btn.classList.add('is-busy');
}

function setTestButtonResult(btn, status, ok, errorMsg) {
  if (!btn) return;
  btn.disabled = false;
  btn.classList.remove('is-busy');
  if (ok) {
    btn.textContent = 'Success';
    btn.classList.add('is-ok');
    btn.classList.remove('is-err');
    if (status) {
      status.textContent = '';
      status.className = 'status-text';
    }
    return;
  }
  btn.textContent = 'Error';
  btn.classList.add('is-err');
  btn.classList.remove('is-ok');
  if (status) {
    status.textContent = errorMsg || 'Something went wrong.';
    status.className = 'status-text err';
  }
}

async function validateComputeKey() {
  const btn = $('#validate-key');
  const status = $('#validate-key-status');
  const key = $('#set-compute-key').value.trim();
  if (!key) {
    setTestButtonResult(btn, status, false, 'Paste a key first.');
    return;
  }
  setTestButtonBusy(btn, status);
  try {
    const res = await fetch('/api/validate-key', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ computeApiKey: key, computeBaseUrl: state.settings.computeBaseUrl || undefined }),
    });
    const data = await res.json();
    if (data.ok) {
      setTestButtonResult(btn, status, true);
    } else {
      setTestButtonResult(btn, status, false, data.error || 'Key validation failed.');
    }
  } catch (e) {
    setTestButtonResult(btn, status, false, e?.message || 'Request failed.');
  }
}

async function testLlm() {
  const btn = $('#test-llm');
  const status = $('#test-llm-status');
  const preset = $('#llm-preset').value;
  if (preset === 'off') {
    setTestButtonResult(btn, status, false, 'LLM is turned off.');
    return;
  }
  if (preset !== 'custom') updateLlmFieldsForPreset(preset, true);
  const defs = presetDefaults(preset);
  const llm = {
    provider: preset,
    baseUrl: defs?.baseUrl || $('#llm-base').value.trim(),
    model: defs?.model || $('#llm-model').value.trim(),
    apiKey: $('#llm-key').value.trim(),
  };
  if (!llm.baseUrl || !llm.model) {
    setTestButtonResult(btn, status, false, 'Base URL and model are required.');
    return;
  }
  setTestButtonBusy(btn, status);
  try {
    const res = await fetch('/api/test-llm', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ llm }),
    });
    const data = await res.json();
    if (data.ok) {
      setTestButtonResult(btn, status, true);
    } else {
      setTestButtonResult(btn, status, false, data.error || 'Validation failed.');
    }
  } catch (e) {
    setTestButtonResult(btn, status, false, e?.message || 'Request failed.');
  }
}

// ---------- wiring ----------
function wire() {
  $('#scan-input').addEventListener('input', () => {
    updateKindBadge();
    autoGrowInput();
  });
  $('#scan-input').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      startScan();
    }
  });
  $('#start-scan').addEventListener('click', (e) => {
    burstSandFromElement(e.currentTarget);
    startScan();
  });
  $('#cancel-scan').addEventListener('click', cancelScan);
  $('#open-settings').addEventListener('click', openSettings);
  $('#open-history').addEventListener('click', openHistory);
  $('#open-about').addEventListener('click', openAbout);
  const copyInstallButton = $('#copy-cli-install');
  copyInstallButton.replaceChildren(iconEl('copy', 16));
  copyInstallButton.addEventListener('click', copyCliInstallCommands);
  $('#close-panel')?.addEventListener('click', closePanel);
  $('#key-gate-form').addEventListener('submit', saveGateKey);
  $('#save-settings').addEventListener('click', saveSettingsFromModal);
  $('#validate-key').addEventListener('click', validateComputeKey);
  $('#test-llm').addEventListener('click', testLlm);
  $('#clear-history').addEventListener('click', clearHistory);
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    if ($('#panel-section')?.classList.contains('is-open')) closePanel();
  });
  $('#llm-preset').addEventListener('change', (e) => {
    updateLlmFieldsForPreset(e.target.value, true);
    if (panelKind === 'settings') {
      requestAnimationFrame(() => {
        settingsBodyHeight = 0;
        measureSettingsBodyHeight();
        const body = $('#panel-settings');
        if (body) setPanelBodyHeight(Math.ceil(body.scrollHeight), true);
      });
    }
  });
  $('#toggle-compute-key').addEventListener('click', () => {
    const input = $('#set-compute-key');
    setSecretVisibility(input, $('#toggle-compute-key'), input.type === 'password');
  });
  $('#toggle-llm-key').addEventListener('click', () => {
    const input = $('#llm-key');
    setSecretVisibility(input, $('#toggle-llm-key'), input.type === 'password');
  });
  const examples = $('#examples');
  if (examples) {
    examples.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-example]');
      if (!btn) return;
      $('#scan-input').value = btn.dataset.example;
      updateKindBadge();
      autoGrowInput();
      $('#scan-input').focus();
    });
  }
}

initSandBackground();
wire();
populatePresets();
renderConfigPills();
renderHistory();
updateKindBadge();
autoGrowInput();
updateKeyGate();
loadConfig();
