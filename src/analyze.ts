import type {
  Evidence,
  Indicator,
  Severity,
  StaticScan,
  Verdict,
} from './types.ts';

export const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 50,
  high: 25,
  medium: 10,
  low: 4,
  info: 0,
};

export const VERDICT_LABELS: Record<Verdict, string> = {
  clean: 'Looks clean',
  suspicious: 'Suspicious',
  dangerous: 'Dangerous',
  inconclusive: 'Inconclusive',
};

/** Domains that package managers and common dev tooling legitimately contact. */
export const BENIGN_DOMAINS = new Set([
  'registry.npmjs.org',
  'registry.yarnpkg.com',
  'pypi.org',
  'files.pythonhosted.org',
  'pypi.python.org',
  'github.com',
  'api.github.com',
  'raw.githubusercontent.com',
  'codeload.github.com',
  'objects.githubusercontent.com',
  'release-assets.githubusercontent.com',
  'gitlab.com',
  'bitbucket.org',
  'deb.debian.org',
  'security.debian.org',
  'archive.ubuntu.com',
  'security.ubuntu.com',
  'ports.ubuntu.com',
  'ppa.launchpadcontent.net',
  'keyserver.ubuntu.com',
  'registry-1.docker.io',
  'auth.docker.io',
  'production.cloudflare.docker.com',
  'crates.io',
  'static.crates.io',
  'index.crates.io',
  'proxy.golang.org',
  'sum.golang.org',
  'storage.googleapis.com',
  'go.dev',
  'dl.google.com',
  'nodejs.org',
  'nodejs.org.',
  'registry.npmmirror.com',
  'cdn.jsdelivr.net',
  'unpkg.com',
  'bun.sh',
  'astral.sh',
  'sh.rustup.rs',
  'static.rust-lang.org',
  'rustup.rs',
  'get.docker.com',
  'download.docker.com',
  'packages.microsoft.com',
  'cli.github.com',
  'formulae.brew.sh',
]);

const METADATA_IPS = new Set(['169.254.169.254', '100.100.100.200', 'fd00:ec2::254']);

const PERSISTENCE_PATHS = [
  /\/\.bashrc$/,
  /\/\.bash_profile$/,
  /\/\.profile$/,
  /\/\.zshrc$/,
  /\/\.zprofile$/,
  /\/\.config\/autostart\//,
  /\/\.config\/systemd\//,
  /\/\.ssh\/authorized_keys$/,
  /\/etc\/systemd\//,
  /\/etc\/rc\.local$/,
  /\/etc\/cron/,
  /\/var\/spool\/cron/,
  /\/etc\/profile\.d\//,
  /\/\.bash_login$/,
  /\/\.xprofile$/,
  /\/\.xsessionrc$/,
];

const STAGING_PATH_RE = /(stolen|exfil|dump|loot|creds|secrets?|keys?|passw|token|cookies?|wallet|history)/i;

const STATIC_PATTERN_MAP: Record<
  string,
  { severity: Severity; category: string; title: string }
> = {
  remote_pipe_shell: {
    severity: 'critical',
    category: 'execution',
    title: 'Remote download piped straight into a shell',
  },
  base64_pipe_exec: {
    severity: 'critical',
    category: 'obfuscation',
    title: 'Base64-decoded payload piped into a shell',
  },
  cloud_metadata: {
    severity: 'critical',
    category: 'data',
    title: 'Code targets the cloud instance metadata service',
  },
  base64_exec: {
    severity: 'high',
    category: 'obfuscation',
    title: 'Decodes and executes an encoded payload',
  },
  remote_pipe_interpreter: {
    severity: 'high',
    category: 'execution',
    title: 'Remote download piped into an interpreter',
  },
  sensitive_access: {
    severity: 'high',
    category: 'data',
    title: 'Code references credential or personal-data files',
  },
  exfil_domains: {
    severity: 'high',
    category: 'network',
    title: 'Code references an exfiltration / webhook service',
  },
  reverse_shell: {
    severity: 'high',
    category: 'execution',
    title: 'Reverse shell pattern detected',
  },
  persistence: {
    severity: 'high',
    category: 'persistence',
    title: 'Code writes persistence hooks',
  },
  destructive: {
    severity: 'high',
    category: 'impact',
    title: 'Destructive filesystem command detected',
  },
  download_exec: {
    severity: 'high',
    category: 'execution',
    title: 'Downloads a file and then executes it',
  },
  crypto_wallet: {
    severity: 'medium',
    category: 'data',
    title: 'Code references crypto wallets or seed phrases',
  },
  crontab_use: {
    severity: 'medium',
    category: 'persistence',
    title: 'Modifies crontab',
  },
  sudo_use: {
    severity: 'medium',
    category: 'privilege',
    title: 'Uses sudo or setuid bits',
  },
  history_clear: {
    severity: 'medium',
    category: 'evasion',
    title: 'Clears shell history',
  },
  eval_usage: {
    severity: 'low',
    category: 'obfuscation',
    title: 'Uses eval/exec to run generated code',
  },
  anti_analysis: {
    severity: 'low',
    category: 'evasion',
    title: 'Checks for sandboxes, VMs or containers',
  },
  env_enum: {
    severity: 'low',
    category: 'recon',
    title: 'Enumerates environment variables',
  },
};

export interface AnalysisInput {
  evidence: Evidence;
  staticScan: StaticScan | null;
  /** Commands that were actually attempted (including failed runs). */
  attemptedRuns?: number;
  agentObservations?: string[];
  /** Hostname of the LLM endpoint the in-sandbox coding agent talked to. */
  harnessEndpointHost?: string;
}

export interface AnalysisResult {
  verdict: Verdict;
  verdictLabel: string;
  score: number;
  headline: string;
  summary: string;
  indicators: Indicator[];
}

function hostOfEndpoint(ep: { hosts?: string[]; ip: string }): string {
  if (ep.hosts && ep.hosts.length > 0) return ep.hosts[0];
  return ep.ip;
}

function isBenignHost(host: string): boolean {
  const h = host.toLowerCase().replace(/\.$/, '');
  if (BENIGN_DOMAINS.has(h)) return true;
  for (const d of BENIGN_DOMAINS) {
    if (h.endsWith('.' + d)) return true;
  }
  return false;
}

function makeIndicator(
  id: string,
  severity: Severity,
  category: string,
  title: string,
  description: string,
  evidence: string[],
): Indicator {
  return {
    id,
    severity,
    category,
    title,
    description,
    evidence: evidence.slice(0, 8),
    weight: SEVERITY_WEIGHT[severity],
  };
}

export function analyzeEvidence(input: AnalysisInput): AnalysisResult {
  const { evidence, staticScan } = input;
  const indicators: Indicator[] = [];
  const seen = new Set<string>();
  const add = (ind: Indicator) => {
    if (seen.has(ind.id)) return;
    seen.add(ind.id);
    indicators.push(ind);
  };

  const HARNESS_PATH = /^\/tmp\/monitor(\/|$)/;
  const ev = evidence || ({} as Evidence);
  const rawReads = (ev.sensitive_reads || []).filter((r) => r.success !== false);
  const execs = ev.execs || [];
  // Package managers read their own config (~/.npmrc, .yarnrc, ...) on every
  // install; that is normal, so only score it when it cannot be attributed to
  // a package-manager run.
  const pkgManagerRuns = new Set<number>();
  for (const e of execs) {
    if (typeof e.run === 'number' && /(^|\/)(npm|pnpm|yarn|npx|bunx?|corepack)$/.test(e.path)) {
      pkgManagerRuns.add(e.run);
    }
  }
  const pkgConfigReadRe = /(^|\/)\.(npmrc|yarnrc(\.yml)?|pnpmrc|bunfig\.toml)$/i;
  const pkgConfigReads = rawReads.filter(
    (r) => pkgConfigReadRe.test(r.path) && typeof r.run === 'number' && pkgManagerRuns.has(r.run),
  );
  const reads = rawReads.filter((r) => !pkgConfigReads.includes(r));
  const uploads = ev.uploads || [];
  const canaries = ev.canary_hits || [];
  const endpoints = ev.endpoints || [];
  const http = ev.http || [];
  const sysNew = (ev.system_new || []).filter((p) => !HARNESS_PATH.test(p));
  const sysMod = (ev.system_modified || []).filter((p) => !HARNESS_PATH.test(p));
  const wsNew = ev.workspace_new || [];
  const wsMod = ev.workspace_modified || [];
  const deleted = (ev.deleted_files || []).filter((p) => !HARNESS_PATH.test(p));
  const fileWrites = (ev.file_writes || []).filter((w) => !HARNESS_PATH.test(w.path));
  const runs = ev.runs || [];
  const dns = ev.dns_queries || [];
  const sni = ev.tls_sni || [];

  // 1. Canary exfiltration (runtime)
  if (canaries.length > 0) {
    const tokens = Array.from(new Set(canaries.map((c) => c.token)));
    add(
      makeIndicator(
        'canary_exfil',
        'critical',
        'exfil',
        'Canary secrets were sent off the sandbox',
        `The artifact transmitted ${tokens.length} planted decoy secret${tokens.length === 1 ? '' : 's'} in outbound network traffic. These look like real credentials (SSH keys, cloud keys, tokens) but are unique canaries — their presence on the wire proves data theft.`,
        canaries.map((c) => {
          const host = c.hosts?.[0] || c.dst_ip;
          return `${c.token} -> ${host}:${c.dst_port} (${c.proto})`;
        }),
      ),
    );
  }

  // 2. Sensitive file reads (runtime)
  if (reads.length > 0) {
    const paths = Array.from(new Set(reads.map((r) => r.path)));
    const reasons = Array.from(new Set(reads.map((r) => r.reason)));
    const severe = paths.length >= 3;
    add(
      makeIndicator(
        'sensitive_reads',
        severe ? 'critical' : 'high',
        'data',
        severe ? 'Credential harvesting behavior' : 'Read sensitive credential files',
        `The artifact opened ${paths.length} sensitive file${paths.length === 1 ? '' : 's'} (${reasons.join(', ')}). The sandbox is planted with fake credentials, so reading them is a strong sign the artifact hunts for secrets.`,
        reads.map((r) => `${r.path} (${r.reason})`),
      ),
    );
  }

  // 2b. Package-manager config reads are expected during a normal install
  if (pkgConfigReads.length > 0) {
    add(
      makeIndicator(
        'package_manager_config',
        'info',
        'context',
        'Package manager read its own config file',
        `npm/pnpm/yarn read ${Array.from(new Set(pkgConfigReads.map((r) => r.path))).join(', ')} during a package-manager run. That is normal install behavior and is not scored; it would only be a problem if the file content was uploaded somewhere.`,
        pkgConfigReads.map((r) => `${r.path} (run #${r.run})`),
      ),
    );
  }

  // 3. Cloud metadata access (runtime)
  const metadataEndpoints = endpoints.filter((e) => METADATA_IPS.has(e.ip));
  const metadataConnects = (ev.connects || []).filter((c) => METADATA_IPS.has(c.ip));
  if (metadataEndpoints.length > 0 || metadataConnects.length > 0) {
    const evList = [
      ...metadataEndpoints.map((e) => `${e.ip}:${e.port} (${e.proto})`),
      ...metadataConnects.map((c) => `${c.ip}:${c.port}`),
    ];
    add(
      makeIndicator(
        'cloud_metadata',
        'critical',
        'data',
        'Attempted cloud metadata service access',
        'The artifact contacted a cloud instance metadata endpoint (169.254.169.254 / 100.100.100.200). On real cloud hosts this is the classic route to steal the machine’s IAM credentials.',
        Array.from(new Set(evList)),
      ),
    );
  }

  // 4. Data uploads (runtime)
  if (uploads.length > 0) {
    const hostSet = Array.from(
      new Set(uploads.map((u) => u.host || u.hosts?.[0] || u.dst_ip).filter(Boolean)),
    );
    add(
      makeIndicator(
        'data_upload',
        'high',
        'exfil',
        'Uploaded data to a remote server',
        `The artifact sent ${uploads.length} HTTP upload${uploads.length === 1 ? '' : 's'} to ${hostSet.join(', ')}.`,
        uploads.map((u) => {
          const target = u.host || u.hosts?.[0] || u.dst_ip;
          return `${u.method} http://${target}${u.path} — ${u.bytes} bytes${u.snippet ? ` — "${u.snippet.replace(/\s+/g, ' ').slice(0, 80)}"` : ''}`;
        }),
      ),
    );
  }

  // 5. Unknown external endpoints (runtime)
  const harnessHost = (input.harnessEndpointHost || '').toLowerCase().replace(/\.$/, '');
  const unknown = endpoints.filter((e) => {
    if (METADATA_IPS.has(e.ip)) return false;
    const hosts = e.hosts || [];
    // The coding agent's own LLM endpoint is chosen by the user.
    if (harnessHost && hosts.some((h) => h.toLowerCase().replace(/\.$/, '') === harnessHost)) return false;
    if (hosts.length > 0 && hosts.every((h) => isBenignHost(h))) return false;
    if (hosts.length === 0 && e.private) return false;
    // Private RFC1918 ranges are the sandbox's own network / infrastructure.
    if (hosts.length === 0 && /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(e.ip)) return false;
    return true;
  });
  if (unknown.length > 0) {
    const hasHost = unknown.some((e) => (e.hosts || []).length > 0);
    add(
      makeIndicator(
        'unknown_endpoints',
        hasHost ? 'medium' : 'low',
        'network',
        'Connected to external endpoints outside the usual registries',
        'Outbound connections to hosts that are not standard package registries or the artifact source. Legitimate installers do this too (CDNs, mirrors, telemetry) — review the endpoints list.',
        unknown.map((e) => {
          const host = hostOfEndpoint(e);
          const bytes = e.outbound_bytes + e.inbound_bytes;
          return `${host}${host !== e.ip ? ` (${e.ip})` : ''}:${e.port}/${e.proto}${bytes ? ` — ${bytes} bytes` : ''}`;
        }),
      ),
    );
  }

  // 6. Persistence (runtime)
  const persistMods = sysMod.filter((p) => PERSISTENCE_PATHS.some((rx) => rx.test(p)));
  const persistWrites = fileWrites.filter(
    (w) => w.op !== 'unlink' && PERSISTENCE_PATHS.some((rx) => rx.test(w.path)),
  );
  const persistPaths = Array.from(
    new Set([...persistMods, ...persistWrites.map((w) => w.path)]),
  );
  if (persistPaths.length > 0) {
    add(
      makeIndicator(
        'persistence',
        'high',
        'persistence',
        'Installed persistence hooks',
        'The artifact modified shell startup files, cron, systemd or SSH authorized_keys so it can run again later or keep access.',
        persistPaths,
      ),
    );
  }

  // 7. Files created / modified outside the workspace
  const stagedSensitive = sysNew.filter((p) => STAGING_PATH_RE.test(p));
  if (stagedSensitive.length > 0) {
    add(
      makeIndicator(
        'staged_files',
        'medium',
        'data',
        'Wrote suspicious staging files outside the workspace',
        'The artifact copied or created files whose names suggest stolen credentials or exfiltration staging.',
        stagedSensitive,
      ),
    );
  }
  const otherSysNew = sysNew.filter((p) => !stagedSensitive.includes(p) && !p.startsWith('/tmp/'));
  if (otherSysNew.length > 0) {
    add(
      makeIndicator(
        'system_new_files',
        'low',
        'filesystem',
        'Created files outside the workspace',
        'Files created in system or home directories during the run.',
        otherSysNew,
      ),
    );
  }

  // 8. Deleted files
  if (deleted.length > 0) {
    add(
      makeIndicator(
        'deleted_files',
        'medium',
        'impact',
        'Deleted files during execution',
        'The artifact removed files that existed before the run.',
        deleted,
      ),
    );
  }

  // 9. Workspace changes are informational only (not scored)
  void wsNew;
  void wsMod;

  // 10. Static pattern findings
  if (staticScan) {
    for (const pat of staticScan.patterns || []) {
      const meta = STATIC_PATTERN_MAP[pat.id];
      if (!meta) continue;
      // Avoid double-flagging when runtime already proved the same behavior.
      if (pat.id === 'sensitive_access' && reads.length > 0) continue;
      if (pat.id === 'cloud_metadata' && (metadataEndpoints.length > 0 || metadataConnects.length > 0)) continue;
      if (pat.id === 'persistence' && persistPaths.length > 0) continue;
      if (pat.id === 'crypto_wallet' && reads.some((r) => /wallet/i.test(r.path))) continue;
      const sev = pat.severity === 'critical' && meta.severity !== 'critical' ? meta.severity : meta.severity;
      add(
        makeIndicator(
          `static_${pat.id}`,
          sev,
          meta.category,
          meta.title,
          pat.description + '. Found by static inspection before execution; runtime evidence may or may not trigger it.',
          pat.matches.map((m) => `${m.file}:${m.line} — ${m.text}`),
        ),
      );
    }
  }

  // 11. Suspicious execution surface (many child processes / shell spawning)
  const shells = execs.filter((e) => /\/(ba|z|da)?sh$/.test(e.path));
  if (shells.length >= 4 && indicators.length === 0) {
    add(
      makeIndicator(
        'heavy_shell_use',
        'low',
        'execution',
        'Heavy shell / interpreter spawning',
        'The artifact spawned many shells or interpreters. Common for installers, but also for droppers.',
        shells.slice(0, 6).map((s) => `${s.path} ${s.argv}`.trim().slice(0, 140)),
      ),
    );
  }

  // Sort by weight desc, then severity order
  const order: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  indicators.sort((a, b) => b.weight - a.weight || order[a.severity] - order[b.severity]);

  let score = Math.min(
    100,
    indicators.reduce((sum, ind) => sum + ind.weight, 0),
  );
  const hasCritical = indicators.some((i) => i.severity === 'critical');
  const runsDone = runs.length > 0 || (input.attemptedRuns ?? 0) > 0;

  let verdict: Verdict;
  if (hasCritical || score >= 45) verdict = 'dangerous';
  else if (score >= 10) verdict = 'suspicious';
  else if (!runsDone && indicators.length === 0) verdict = 'inconclusive';
  else if (!runsDone && score > 0) verdict = 'suspicious';
  else verdict = 'clean';

  // Inconclusive if nothing ran and nothing was found.
  if (verdict === 'clean' && !runsDone && indicators.length === 0) {
    verdict = 'inconclusive';
  }

  // Cap clean score display at actual small sum; dangerous capped at 100.
  if (verdict === 'clean') score = Math.min(score, 8);

  const headline = buildHeadline(verdict, indicators, {
    runsDone,
    staticScan,
    dns,
    sni,
  });
  const summary = buildDeterministicSummary({
    verdict,
    indicators,
    evidence: ev,
    staticScan,
    runsDone,
    dns,
    sni,
  });

  return {
    verdict,
    verdictLabel: VERDICT_LABELS[verdict],
    score,
    headline,
    summary,
    indicators,
  };
}

function buildHeadline(
  verdict: Verdict,
  indicators: Indicator[],
  ctx: { runsDone: boolean; staticScan: StaticScan | null; dns: string[]; sni: string[] },
): string {
  if (verdict === 'dangerous') {
    const top = indicators.filter((i) => i.severity === 'critical' || i.severity === 'high');
    const first = top[0]?.title || indicators[0]?.title || 'Malicious behavior observed';
    return top.length > 1
      ? `${first} — plus ${top.length - 1} more serious finding${top.length - 1 === 1 ? '' : 's'}`
      : first;
  }
  if (verdict === 'suspicious') {
    const first = indicators[0]?.title || 'Suspicious behavior observed';
    return indicators.length > 1
      ? `${first} — plus ${indicators.length - 1} more observation${indicators.length - 1 === 1 ? '' : 's'}`
      : first;
  }
  if (verdict === 'inconclusive') {
    return 'Nothing was executed — verdict inconclusive';
  }
  const networkCount = ctx.sni.length || ctx.dns.length;
  if (networkCount > 0) {
    return 'No malicious behavior observed during the monitored run';
  }
  return 'No malicious behavior observed during the monitored run';
}

function buildDeterministicSummary(args: {
  verdict: Verdict;
  indicators: Indicator[];
  evidence: Evidence;
  staticScan: StaticScan | null;
  runsDone: boolean;
  dns: string[];
  sni: string[];
}): string {
  const { verdict, indicators, evidence, staticScan, runsDone, dns, sni } = args;
  const parts: string[] = [];
  const runs = evidence.runs || [];
  const endpoints = evidence.endpoints || [];
  const reads = evidence.sensitive_reads || [];
  const writes = evidence.file_writes || [];

  if (verdict === 'inconclusive') {
    parts.push(
      'The artifact could not be executed successfully in the sandbox, and static inspection did not find strong indicators. Treat this as unknown rather than safe.',
    );
  } else if (verdict === 'dangerous') {
    parts.push(
      'The monitored run shows behavior consistent with malware or a credential-stealing installer.',
    );
  } else if (verdict === 'suspicious') {
    parts.push(
      'The artifact did some things worth a careful look before running it on a real machine.',
    );
  } else {
    parts.push('The monitored run did not show malicious behavior.');
  }

  if (runs.length > 0) {
    const cmds = runs.map((r) => `\`${r.command.replace(/\s+/g, ' ').slice(0, 80)}\``).join(', ');
    parts.push(
      `Executed ${runs.length} monitored command${runs.length === 1 ? '' : 's'} (${cmds}) in a disposable sandbox.`,
    );
  } else if (!runsDone) {
    parts.push('No commands were executed in the sandbox.');
  }

  if (reads.length > 0) {
    parts.push(
      `It read ${reads.length} planted sensitive file${reads.length === 1 ? '' : 's'} such as ${reads
        .slice(0, 3)
        .map((r) => `\`${r.path}\``)
        .join(', ')}.`,
    );
  }
  const leaks = evidence.canary_hits || [];
  if (leaks.length > 0) {
    const hosts = Array.from(
      new Set(leaks.map((c) => c.hosts?.[0] || c.dst_ip)),
    );
    parts.push(
      `Planted canary secrets were observed leaving the sandbox toward ${hosts.slice(0, 4).join(', ')}.`,
    );
  }
  if (endpoints.length > 0) {
    const named = endpoints
      .map((e) => e.hosts?.[0])
      .filter((h): h is string => Boolean(h));
    const all = Array.from(new Set([...named, ...endpoints.filter((e) => !(e.hosts || []).length).map((e) => e.ip)]));
    parts.push(
      `Network: contacted ${all.slice(0, 6).join(', ')}${all.length > 6 ? ` and ${all.length - 6} more` : ''}.`,
    );
  } else if (sni.length > 0 || dns.length > 0) {
    const hosts = Array.from(new Set([...sni, ...dns]));
    parts.push(`DNS/TLS activity observed for ${hosts.slice(0, 6).join(', ')}.`);
  }
  if (writes.length > 0) {
    const uniq = Array.from(new Set(writes.map((w) => w.path)));
    parts.push(`It touched ${uniq.length} file path${uniq.length === 1 ? '' : 's'} (writes/deletes/renames).`);
  }
  if (staticScan && staticScan.total_files > 0) {
    const kinds = staticScan.primary_kind !== 'unknown' ? ` (${staticScan.primary_kind})` : '';
    parts.push(
      `Static scan inspected ${staticScan.total_files} file${staticScan.total_files === 1 ? '' : 's'}${kinds}.`,
    );
  }
  if (indicators.length > 0 && verdict !== 'dangerous' && verdict !== 'suspicious') {
    parts.push(
      `Minor observations: ${indicators.map((i) => i.title.toLowerCase()).join('; ')}.`,
    );
  }
  return parts.join(' ');
}

/** Build the plain-text evidence brief handed to the LLM for the final summary. */
export function buildLlmEvidenceBrief(args: {
  inputLabel: string;
  staticScan: StaticScan | null;
  evidence: Evidence;
  analysis: AnalysisResult;
  agentObservations?: string[];
  harnessTranscript?: string;
  harnessCommands?: Array<{ path: string; argv: string }>;
}): string {
  const { inputLabel, staticScan, evidence, analysis, agentObservations, harnessTranscript, harnessCommands } = args;
  const lines: string[] = [];
  lines.push(`Artifact: ${inputLabel}`);
  lines.push(`Rule-based verdict: ${analysis.verdict} (score ${analysis.score}/100)`);
  lines.push(`Headline: ${analysis.headline}`);
  if (staticScan) {
    lines.push(
      `Static scan: ${staticScan.total_files} files, kind=${staticScan.primary_kind}, ${staticScan.total_bytes} bytes, ${staticScan.patterns.length} pattern groups, ${staticScan.urls.length} URLs.`,
    );
    if (staticScan.files.length > 0) {
      lines.push(
        'Files: ' +
          staticScan.files
            .slice(0, 25)
            .map((f) => `${f.path} (${f.size}B)`)
            .join(', '),
      );
    }
    if (staticScan.readme) {
      lines.push('README excerpt:\n' + staticScan.readme.slice(0, 1200));
    }
  }
  lines.push(
    `Runs (${evidence.runs?.length || 0}): ` +
      (evidence.runs || [])
        .map(
          (r) =>
            `#${r.n} ${JSON.stringify(r.command)} exit=${r.exit_code} stdout=${JSON.stringify((r.stdout || '').slice(0, 500))} stderr=${JSON.stringify((r.stderr || '').slice(0, 300))}`,
        )
        .join('\n  '),
  );
  lines.push(
    'Indicators:\n' +
      (analysis.indicators.length
        ? analysis.indicators
            .map(
              (i) =>
                `- [${i.severity}] ${i.title}: ${i.description} Evidence: ${i.evidence.slice(0, 4).join(' | ')}`,
            )
            .join('\n')
        : '- none'),
  );
  const reads = evidence.sensitive_reads || [];
  if (reads.length) {
    lines.push(
      'Sensitive reads: ' + reads.slice(0, 15).map((r) => `${r.path} (${r.reason})`).join(', '),
    );
  }
  const eps = evidence.endpoints || [];
  if (eps.length) {
    lines.push(
      'Endpoints: ' +
        eps
          .slice(0, 20)
          .map(
            (e) =>
              `${e.hosts?.[0] || e.ip}:${e.port}/${e.proto} out=${e.outbound_bytes}B in=${e.inbound_bytes}B`,
          )
          .join(', '),
    );
  }
  const ups = evidence.uploads || [];
  if (ups.length) {
    lines.push(
      'Uploads: ' +
        ups
          .slice(0, 10)
          .map((u) => `${u.method} ${u.host || u.dst_ip}${u.path} ${u.bytes}B snippet=${JSON.stringify((u.snippet || '').slice(0, 80))}`)
          .join('; '),
    );
  }
  const hits = evidence.canary_hits || [];
  if (hits.length) {
    lines.push(
      'Canary leaks: ' +
        hits.slice(0, 10).map((c) => `${c.token} -> ${c.hosts?.[0] || c.dst_ip}:${c.dst_port}`).join('; '),
    );
  }
  if ((evidence.dns_queries || []).length) {
    lines.push('DNS queries: ' + evidence.dns_queries.slice(0, 25).join(', '));
  }
  if ((evidence.tls_sni || []).length) {
    lines.push('TLS SNI: ' + evidence.tls_sni.slice(0, 25).join(', '));
  }
  if ((evidence.system_new || []).length) {
    lines.push('New files outside workspace: ' + evidence.system_new.slice(0, 25).join(', '));
  }
  if ((evidence.system_modified || []).length) {
    lines.push('Modified files outside workspace: ' + evidence.system_modified.slice(0, 25).join(', '));
  }
  if ((evidence.deleted_files || []).length) {
    lines.push('Deleted files: ' + evidence.deleted_files.slice(0, 15).join(', '));
  }
  if (harnessCommands && harnessCommands.length) {
    lines.push(
      'In-sandbox coding agent commands observed (from strace):\n' +
        harnessCommands
          .slice(0, 40)
          .map((c) => `- ${c.path} ${c.argv}`.trim().slice(0, 200))
          .join('\n'),
    );
  }
  if (harnessTranscript) {
    lines.push('In-sandbox coding agent final report:\n' + harnessTranscript.slice(-4000));
  }
  const obs = agentObservations || [];
  if (obs.length) {
    lines.push('Analyst agent observations:\n' + obs.slice(0, 15).map((o) => `- ${o}`).join('\n'));
  }
  return lines.join('\n');
}
