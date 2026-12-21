/**
 * Safe environment lookup that works in both Node and the Cloudflare Workers
 * runtime (with nodejs_compat, or without `process` defined at all).
 */
export function envGet(name: string): string | undefined {
  try {
    if (typeof process !== 'undefined' && process.env) {
      const value = process.env[name];
      return typeof value === 'string' ? value : undefined;
    }
  } catch {
    // process.env can be unavailable in restricted runtimes.
  }
  return undefined;
}
