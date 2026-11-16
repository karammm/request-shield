// Unit tests: Redis store (against fake node-redis and ioredis clients with real TTL/NX semantics) and CORS helpers.
import assert from 'node:assert/strict';
import express from 'express';
import { ShieldClient, MemorySessionStore, createShieldFetch } from '@request-shield/core';
import { createShieldServer, corsHeaders, withCors } from '@request-shield/server';
import { RedisShieldStore, nodeRedis, ioredis } from '@request-shield/server/redis';
import { expressCors } from '@request-shield/server/express';

// Minimal Redis emulation shared by both fake client shapes.
function fakeRedis() {
  const data = new Map();
  const live = (k) => { const e = data.get(k); if (e && e.exp <= Date.now()) data.delete(k); return data.get(k); };
  const core = {
    get: async (k) => live(k)?.v ?? null,
    set: async (k, v, px, nx) => { if (nx && live(k)) return null; data.set(k, { v, exp: Date.now() + px }); return 'OK'; },
  };
  return {
    data,
    nodeRedisClient: { get: core.get, set: (k, v, o) => core.set(k, v, o.PX, !!o.NX) },
    ioredisClient: { get: core.get, set: (k, v, _px, ms, nx) => core.set(k, v, ms, nx === 'NX') },
  };
}

let passed = 0;
const ok = (name) => { passed++; console.log(`  ✓ ${name}`); };

for (const [label, make] of [['node-redis', (f) => nodeRedis(f.nodeRedisClient)], ['ioredis', (f) => ioredis(f.ioredisClient)]]) {
  const f = fakeRedis();
  const store = new RedisShieldStore(make(f));
  // Full flow through the server using the Redis store; two server instances share it.
  const a = createShieldServer({ allowNoAttestation: true, store });
  const b = createShieldServer({ allowNoAttestation: true, store });
  let i = 0;
  const lb = async (input, init = {}) => {
    const req = new Request(input, { ...init, headers: { 'User-Agent': 't', ...Object.fromEntries(new Headers(init.headers)) } });
    const s = i++ % 2 ? b : a; // alternate instances, like a load balancer
    if (new URL(req.url).pathname === '/shield/register') return s.register(req);
    const v = await s.verify(req);
    return v.ok ? new Response('ok') : v.response;
  };
  const c = new ShieldClient({ apiBase: 'https://api.test', fetch: lb, store: new MemorySessionStore() });
  const sf = createShieldFetch(c, lb);
  assert.equal((await sf('https://api.test/api/a')).status, 200);
  assert.equal((await sf('https://api.test/api/b', { method: 'POST', body: 'x' })).status, 200);

  // Replay against the *other* instance is still caught: nonces live in Redis.
  const signed = await c.signRequest('GET', 'https://api.test/api/c');
  const send = () => lb('https://api.test/api/c', { headers: signed.headers });
  assert.equal((await send()).status, 200);
  const again = await send();
  assert.equal(again.headers.get('x-shield-error'), 'replay');
  assert.ok([...f.data.keys()].some((k) => k.startsWith('shield:s:')) && [...f.data.keys()].some((k) => k.startsWith('shield:n:')));
  ok(`${label}: sessions + nonces shared across two server instances`);
}

{
  const f = fakeRedis();
  const store = new RedisShieldStore(nodeRedis(f.nodeRedisClient));
  assert.equal(await store.useNonce('s', 'n', 30), true);
  assert.equal(await store.useNonce('s', 'n', 30), false);
  await new Promise((r) => setTimeout(r, 40));
  assert.equal(await store.useNonce('s', 'n', 30), true);
  ok('nonce TTL expires');
}

{
  const pre = corsHeaders('OPTIONS', 'https://app.test', 'POST', { allowedOrigins: ['https://app.test'] });
  assert.equal(pre.preflight, true);
  for (const h of ['X-Shield-Session', 'X-Shield-Timestamp', 'X-Shield-Nonce', 'X-Shield-Signature']) {
    assert.match(pre.headers['Access-Control-Allow-Headers'], new RegExp(h));
  }
  const evil = corsHeaders('GET', 'https://evil.test', null, { allowedOrigins: ['https://app.test'] });
  assert.equal(evil.headers['Access-Control-Allow-Origin'], undefined);

  const h = withCors(() => new Response('hi'), { allowedOrigins: ['https://app.test'] });
  const r = await h(new Request('https://api.test/x', { headers: { Origin: 'https://app.test' } }));
  assert.equal(r.headers.get('access-control-allow-origin'), 'https://app.test');
  assert.match(r.headers.get('access-control-expose-headers'), /X-Shield-Error/);
  const p = await h(new Request('https://api.test/x', { method: 'OPTIONS', headers: { Origin: 'https://app.test', 'Access-Control-Request-Method': 'POST' } }));
  assert.equal(p.status, 204);
  ok('corsHeaders + withCors');

  const app = express();
  app.use(expressCors({ allowedOrigins: ['https://app.test'], allowCredentials: true }));
  app.get('/x', (_q, s) => s.send('hi'));
  const srv = await new Promise((res) => { const s = app.listen(0, '127.0.0.1', () => res(s)); });
  const base = `http://127.0.0.1:${srv.address().port}`;
  const pf = await fetch(`${base}/x`, { method: 'OPTIONS', headers: { Origin: 'https://app.test', 'Access-Control-Request-Method': 'POST' } });
  assert.equal(pf.status, 204);
  assert.match(pf.headers.get('access-control-allow-headers'), /X-Shield-Signature/);
  assert.equal(pf.headers.get('access-control-allow-credentials'), 'true');
  srv.close();
  ok('expressCors');
}
console.log(`server extras: ${passed} passed`);
