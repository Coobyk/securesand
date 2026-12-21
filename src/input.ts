import type { ResolvedInput } from './types.ts';

const GIT_HOSTS = new Set([
  'github.com',
  'gitlab.com',
  'bitbucket.org',
  'codeberg.org',
  'gitea.com',
  'sr.ht',
]);

export function resolveInput(rawInput: string): ResolvedInput {
  const raw = rawInput.trim();
  if (!raw) throw new InputError('Paste a URL, GitHub repo, shell script, or command first.');
  if (raw.length > 200_000) throw new InputError('Input is too large (200 KB max).');
  if (raw.includes('\0')) throw new InputError('Input contains a NUL byte.');

  // git@host:owner/repo.git
  const ssh = raw.match(/^git@([A-Za-z0-9.-]+):([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+?)(?:\.git)?\/?$/);
  if (ssh) {
    const [, host, path] = ssh;
    return {
      raw,
      kind: 'repo',
      label: `Git repo ${host}/${path}`,
      fetch: { mode: 'git', url: `https://${host}/${path}.git` },
    };
  }

  // Common GitHub shorthand, e.g. `sharkdp/fd`.
  const shorthand = raw.match(/^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)$/);
  if (shorthand) {
    const [, owner, repoInput] = shorthand;
    const repo = repoInput.replace(/\.git$/i, '');
    return {
      raw,
      kind: 'repo',
      label: `GitHub repo ${owner}/${repo}`,
      fetch: { mode: 'git', url: `https://github.com/${owner}/${repo}.git` },
    };
  }

  // single-token http(s) URL
  if (/^https?:\/\/\S+$/i.test(raw)) {
    let u: URL;
    try {
      u = new URL(raw);
    } catch {
      throw new InputError('That URL is not valid.');
    }
    const host = u.hostname.toLowerCase().replace(/^www\./, '');
    const segs = u.pathname.split('/').filter(Boolean);

    if (host === 'github.com' && segs.length >= 2) {
      const owner = segs[0];
      const repo = segs[1].replace(/\.git$/i, '');
      if (segs[2] === 'blob' && segs.length >= 5) {
        const branch = segs[3];
        const rest = segs.slice(4).join('/');
        return {
          raw,
          kind: 'url',
          label: `GitHub file ${owner}/${repo}/${rest}`,
          fetch: {
            mode: 'http',
            url: `https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${rest}`,
          },
        };
      }
      if (segs[2] === 'tree' && segs[3]) {
        return {
          raw,
          kind: 'repo',
          label: `GitHub repo ${owner}/${repo} (${segs[3]})`,
          fetch: {
            mode: 'git',
            url: `https://github.com/${owner}/${repo}.git`,
            branch: segs[3],
          },
        };
      }
      if (segs.length === 2 || (segs.length === 3 && segs[2] === '')) {
        return {
          raw,
          kind: 'repo',
          label: `GitHub repo ${owner}/${repo}`,
          fetch: { mode: 'git', url: `https://github.com/${owner}/${repo}.git` },
        };
      }
    }

    if (GIT_HOSTS.has(host) && segs.length >= 2 && !u.pathname.includes('/-/') && !/\.(sh|py|js|ts|rb|pl|ps1|txt|md|json|yml|yaml|toml|html?)$/i.test(u.pathname)) {
      const clean = u.origin + '/' + segs.slice(0, 2).join('/');
      return {
        raw,
        kind: 'repo',
        label: `Git repo ${host}/${segs.slice(0, 2).join('/')}`,
        fetch: { mode: 'git', url: clean.replace(/\.git$/i, '') + '.git' },
      };
    }

    const ext = (segs[segs.length - 1] ?? '').toLowerCase();
    if (ext.endsWith('.git')) {
      return {
        raw,
        kind: 'repo',
        label: `Git repo ${host}/${segs.slice(0, -1).join('/')}`,
        fetch: { mode: 'git', url: raw },
      };
    }

    const scriptish = /\.(sh|bash|zsh|ksh|py|js|mjs|cjs|ts|rb|pl|ps1|php|lua|run|bin|exe|deb|rpm|appimage|zip|tar|tgz|gz|xz|bz2|7z|pkg|dmg|msi|jar|whl|txt)$/i.test(ext);
    return {
      raw,
      kind: 'url',
      label: scriptish ? `URL ${host}/${segs[segs.length - 1]}` : `URL ${host}`,
      fetch: { mode: 'http', url: raw },
    };
  }

  // Pasted text: script vs one-line command
  const lines = raw.split('\n');
  const nonEmpty = lines.filter((l) => l.trim().length > 0);
  const looksLikeScript =
    raw.startsWith('#!') ||
    nonEmpty.length > 1 ||
    /^\s*(?:#|set\s+-|function\s+|export\s+|if\s+|for\s+|while\s+|case\s+)/m.test(raw);
  if (looksLikeScript) {
    return {
      raw,
      kind: 'script',
      label: 'Pasted shell script',
      fetch: { mode: 'paste', content: raw.endsWith('\n') ? raw : raw + '\n', path: 'script.sh' },
    };
  }
  return {
    raw,
    kind: 'command',
    label: 'Pasted command',
    fetch: { mode: 'command', content: raw, path: 'command.sh' },
  };
}

/**
 * Recognize the common `curl|wget URL | sh` installer form so the downloaded
 * source can be inspected before SecureSand executes it in the sandbox.
 */
export function extractRemotePipeInstaller(input: string): { downloadCommand: string; path: string; sourceUrl: string } | null {
  const match = input.match(/^\s*((?:curl|wget)\b[^|;&]*?)\s*\|\s*(?:sudo\s+)?(?:bash|sh|zsh|dash)\s*$/i);
  const url = match?.[1].match(/https?:\/\/[^\s'"<>]+/i)?.[0];
  // Don't evaluate shell substitutions or redirections during the pre-scan
  // download step. Unsupported command forms keep the regular sandbox path.
  if (!match || !url || /[\r\n;$`()<>\\]/.test(match[1])) return null;
  return {
    downloadCommand: `${match[1].trim()} | tee /workspace/artifact/install.sh >/dev/null && test -s /workspace/artifact/install.sh`,
    path: 'install.sh',
    sourceUrl: url,
  };
}

export class InputError extends Error {}

export function detectInputKindPreview(rawInput: string): { kind: InputKind; label: string } | null {
  try {
    const r = resolveInput(rawInput);
    return { kind: r.kind, label: r.label };
  } catch {
    return null;
  }
}

type InputKind = ResolvedInput['kind'];
