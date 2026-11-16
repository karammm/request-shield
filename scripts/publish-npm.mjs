// Publishes every @request-shield/* package to npm in dependency order.
//   node scripts/publish-npm.mjs --dry-run      check what would be published
//   node scripts/publish-npm.mjs                first manual release (npm asks for your security key / OTP)
//   node scripts/publish-npm.mjs --provenance   CI (GitHub Actions trusted publishing)
// Versions already on the registry are skipped, so a failed run can simply be re-run.
// Run `npm run build` first.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const ORDER = ['core', 'server', 'angular', 'react'];
const args = process.argv.slice(2);
const dryRun = args.includes('--dry-run');
const passThrough = args.filter((a) => a.startsWith('--otp=') || a === '--provenance' || a.startsWith('--tag='));
const out = mkdtempSync(join(tmpdir(), 'request-shield-publish-'));

const quiet = (cmdArgs) => {
  try {
    return execFileSync('npm', cmdArgs, { stdio: ['ignore', 'pipe', 'ignore'], encoding: 'utf8' }).trim();
  } catch {
    return '';
  }
};

// All packages must share one version, and dependents must accept it.
const pkgs = ORDER.map((d) => ({ dir: join('packages', d), ...JSON.parse(readFileSync(join('packages', d, 'package.json'), 'utf8')) }));
const version = pkgs[0].version;
for (const p of pkgs) {
  if (p.version !== version) throw new Error(`${p.name} is ${p.version}, expected ${version} (keep versions in sync)`);
  const dep = p.dependencies?.['@request-shield/core'];
  if (dep && dep !== `^${version}`) throw new Error(`${p.name} depends on core "${dep}", expected "^${version}"`);
  if (!existsSync(join(p.dir, 'dist', 'index.js'))) throw new Error(`${p.name} is not built - run npm run build`);
}

const skippedNew = [];
const failed = [];
for (const { dir, name } of pkgs) {
  if (quiet(['view', `${name}@${version}`, 'version']) === version) {
    console.log(`= ${name}@${version} already published, skipping`);
    continue;
  }
  // Trusted publishing (CI) cannot create a brand-new package: its first version must be published by hand.
  if (process.env.CI && quiet(['view', name, 'name']) !== name) {
    console.log(`! ${name} is not on npm yet - first version must be published manually; skipping`);
    skippedNew.push(name);
    continue;
  }
  const tgz = execFileSync('npm', ['pack', '--pack-destination', out, '--silent'], { cwd: dir, encoding: 'utf8' }).trim().split('\n').pop();
  const publishArgs = ['publish', join(out, tgz), '--access', 'public', ...passThrough, ...(dryRun ? ['--dry-run'] : [])];
  console.log(`> npm ${publishArgs.join(' ').replace(/--otp=\d+/, '--otp=******')}`);
  try {
    execFileSync('npm', publishArgs, { stdio: 'inherit' });
  } catch {
    failed.push(`${name}@${version}`);
  }
}
if (skippedNew.length) console.log(`::warning::Not published (new packages need a manual first publish): ${skippedNew.join(', ')}`);
if (failed.length) {
  console.log(`::error::Failed to publish: ${failed.join(', ')}`);
  process.exit(1);
}
console.log(dryRun ? 'Dry run complete.' : 'All packages published.');
// New packages can take a few minutes to show on npmjs.com (CDN cache).
// `npm access list packages @request-shield` shows them immediately.
