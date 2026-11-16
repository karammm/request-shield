// RedisShieldStore with the real `redis` and `ioredis` npm clients over the real Redis protocol (miniredis).
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createClient } from 'redis';
import Redis from 'ioredis';
import { RedisShieldStore, nodeRedis, ioredis } from '@request-shield/server/redis';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const bin = join(mkdtempSync(join(tmpdir(), 'rs-')), 'miniredis');
execFileSync('go', ['build', '-o', bin, '.'], { cwd: join(root, 'tests/miniredis'), stdio: 'inherit' });
const proc = spawn(bin, [], { stdio: ['ignore', 'pipe', 'inherit'] });
const addr = await new Promise((r) => proc.stdout.once('data', (d) => r(d.toString().trim())));

const session = { id: 'sess1', publicKey: { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' }, platform: 'web', expiresAt: Date.now() + 1000 };
async function exercise(label, commands, close) {
  const store = new RedisShieldStore(commands, `t:${label}:`);
  await store.saveSession(session, 60_000);
  assert.deepEqual(await store.getSession('sess1'), session);
  assert.equal(await store.getSession('nope'), null);
  assert.equal(await store.useNonce('sess1', 'n1', 60_000), true);
  assert.equal(await store.useNonce('sess1', 'n1', 60_000), false);
  assert.equal(await store.useNonce('sess1', 'n2', 60_000), true);
  await close();
  console.log(`  ✓ ${label} against real Redis protocol`);
}
try {
  const nr = await createClient({ url: `redis://${addr}` }).connect();
  await exercise('node-redis', nodeRedis(nr), () => nr.quit());
  const io = new Redis(`redis://${addr}`);
  await exercise('ioredis', ioredis(io), () => io.quit());
  console.log('redis (real clients): 2 passed');
} finally {
  proc.kill('SIGINT');
}
