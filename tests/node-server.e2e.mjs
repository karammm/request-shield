// End-to-end: real @request-shield/core client against @request-shield/server on Express,
// plus the same server through the standard Fetch API (Workers / Bun / Deno style).
import assert from 'node:assert/strict';
import express from 'express';
import { ShieldClient, MemorySessionStore, createShieldFetch } from '@request-shield/core';
import { createShieldServer } from '@request-shield/server';
import { expressShield } from '@request-shield/server/express';

const ORIGIN = 'http://localhost:5173';
let passed = 0;
async function test(name, fn) {
  await fn();
  passed++;
  console.log(`  ✓ ${name}`);
}

assert.throws(() => createShieldServer({}), /verifyAttestation is required/);

// ---------- Express ----------
const rejects = [];
const shield = expressShield(
  createShieldServer({ allowedOrigins: [ORIGIN], allowNoAttestation: true, onReject: (c) => rejects.push(c) }),
);
const app = express();
app.post('/shield/register', shield.register);
app.use('/api', shield.protect);
app.use(express.json()); // must be a no-op after protect
app.get('/api/hello', (req, res) => res.json({ query: req.query, platform: req.shieldSession.platform }));
app.post('/api/echo', (req, res) => res.json({ received: req.body, rawBytes: req.rawBody.length }));
const server = await new Promise((r) => {
  const s = app.listen(0, '127.0.0.1', () => r(s));
});
const API = `http://127.0.0.1:${server.address().port}`;
const browserFetch = (url, init = {}) => fetch(url, { ...init, headers: { ...init.headers, Origin: ORIGIN } });

try {
  const client = new ShieldClient({ apiBase: API, fetch: browserFetch, store: new MemorySessionStore() });
  const sfetch = createShieldFetch(client);

  await test('express: signed GET with query', async () => {
    const res = await sfetch(`${API}/api/hello?q=a%20b`);
    assert.equal(res.status, 200, await res.clone().text());
    assert.deepEqual(await res.json(), { query: { q: 'a b' }, platform: 'web' });
  });

  await test('express: signed POST JSON reaches handler parsed (body-parser after protect is a no-op)', async () => {
    const payload = { amount: 100, note: 'ünïcødé' };
    const res = await sfetch(`${API}/api/echo`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const body = await res.json();
    assert.deepEqual(body.received, payload);
    assert.equal(body.rawBytes, new TextEncoder().encode(JSON.stringify(payload)).length);
  });

  const signed = await client.signRequest('POST', `${API}/api/echo`, '{"amount":100}');
  const raw = (body, extra = {}) =>
    fetch(`${API}/api/echo`, { method: 'POST', headers: { ...signed.headers, 'Content-Type': 'application/json', ...extra }, body });

  await test('express: copied request works once, then replay is rejected', async () => {
    assert.equal((await raw('{"amount":100}')).status, 200);
    const again = await raw('{"amount":100}');
    assert.equal(again.status, 401);
    assert.equal(again.headers.get('x-shield-error'), 'replay');
  });

  await test('express: tampered body / unsigned / other User-Agent are rejected', async () => {
    const s = await client.signRequest('POST', `${API}/api/echo`, '{"amount":100}');
    const tampered = await fetch(`${API}/api/echo`, { method: 'POST', headers: s.headers, body: '{"amount":999}' });
    assert.equal(tampered.headers.get('x-shield-error'), 'signature');
    assert.equal((await fetch(`${API}/api/hello`)).headers.get('x-shield-error'), 'missing');
    const s2 = await client.signRequest('GET', `${API}/api/hello`);
    const curl = await fetch(`${API}/api/hello`, { headers: { ...s2.headers, 'User-Agent': 'curl/8.7.1' } });
    assert.equal(curl.headers.get('x-shield-error'), 'session');
  });

  await test('express: registration without browser Origin is rejected', async () => {
    const res = await fetch(`${API}/shield/register`, { method: 'POST', body: '{}' });
    assert.equal(res.status, 403);
  });

  await test('express: revoked session → client re-registers and retries', async () => {
    (await client.getSession()).sessionId = 'revoked';
    assert.equal((await sfetch(`${API}/api/hello`)).status, 200);
  });

  await test('onReject hook saw every rejection', async () => {
    assert.deepEqual([...new Set(rejects)].sort(), ['missing', 'origin', 'replay', 'session', 'signature']);
  });
} finally {
  server.close();
}

// ---------- Fetch API (Cloudflare Workers / Bun / Deno handler shape) ----------
await test('fetch-API handler: register + verify + skew', async () => {
  let clock = Date.now();
  const s = createShieldServer({ allowedOrigins: [ORIGIN], allowNoAttestation: true, now: () => clock });
  const handler = async (req) => {
    const url = new URL(req.url);
    if (url.pathname === '/shield/register') return s.register(req);
    const v = await s.verify(req);
    if (!v.ok) return v.response;
    return Response.json({ ok: true, echoed: new TextDecoder().decode(v.body) });
  };
  // Route the client's fetch straight into the handler, as a Worker would receive it.
  // (Header objects created by Node's Request allow Origin/User-Agent.)
  const worker = (input, init = {}) =>
    handler(new Request(input, { ...init, headers: { 'User-Agent': 'test', Origin: ORIGIN, ...Object.fromEntries(new Headers(init.headers)) } }));
  const c = new ShieldClient({ apiBase: 'https://api.example.com', fetch: worker, store: new MemorySessionStore() });
  const f = createShieldFetch(c, worker);

  const ok = await f('https://api.example.com/api/x', { method: 'POST', body: 'hi' });
  assert.deepEqual(await ok.json(), { ok: true, echoed: 'hi' });

  const sig = await c.signRequest('GET', 'https://api.example.com/api/x');
  clock += 5 * 60_000;
  const late = await handler(new Request('https://api.example.com/api/x', { headers: { ...sig.headers, 'User-Agent': 'test' } }));
  assert.equal(late.headers.get('x-shield-error'), 'skew');
});

console.log(`\nnode server: ${passed} passed`);
