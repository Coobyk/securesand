import { execFileSync, spawnSync } from 'node:child_process';

const commit = execFileSync('git', ['rev-parse', '--short', 'HEAD'], { encoding: 'utf8' }).trim();
const result = spawnSync('wrangler', ['deploy', '--var', `SECURESAND_COMMIT:${commit}`], { stdio: 'inherit' });
if (result.error) throw result.error;
process.exitCode = result.status ?? 1;
