// End-to-end: real @request-shield/core client (Node WebCrypto) against the real Go example server.
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import axios from 'axios';
import { ShieldClient, MemorySessionStore, createShieldFetch, attachShieldToAxios } from '@request-shield/core';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const PORT = 18787;
const API = `http://127.0.0.1:${PORT}`;
const ORIGIN = 'http://localhost:5173';

const bin = join(mkdtempSync(join(tmpdir(), 'rs-')), 'server');
execFileSync('go', ['build', '-o', bin, './example'], { cwd: join(root, 'server/go'), stdio: 'inherit' });
const server = spawn(bin, [], {
  env: { ...process.env, PORT: String(PORT), SHIELD_DEV: '1', ALLOWED_ORIGINS: ORIGIN },
  stdio: ['ignore', 'ignore', 'pipe'],
});
let serverLog = '';
server.stderr.on('data', (d) => (serverLog += d));

// Node's fetch doesn't send Origin; a browser always does. Simulate the browser for registration.
const browserFetch = (url, init = {}) => fetch(url, { ...init, headers: { ...init.headers, Origin: ORIGIN } });

let passed = 0;
async function test(name, fn) {
  try {
    await fn();
    passed++;
    console.log(`  ✓ ${name}`);
  } catch (e) {
    console.log(`  ✗ ${name}\n${serverLog}`);
    throw e;
  }
}

try {
  for (let i = 0; ; i++) {
    try {
      await fetch(API);
      break;
    } catch {
      if (i > 50) throw new Error('server did not start');
      await new Promise((r) => setTimeout(r, 100));
    }
  }

  const store = new MemorySessionStore();
  const client = new ShieldClient({ apiBase: API, fetch: browserFetch, store });
  const sfetch = createShieldFetch(client);

  await test('signed GET with query succeeds', async () => {
    const res = await sfetch(`${API}/api/hello?name=a%20b&x=1`);
    assert.equal(res.status, 200, await res.clone().text());
    assert.deepEqual((await res.json()).query, { name: ['a b'], x: ['1'] });
  });

  await test('signed POST JSON (unicode) succeeds', async () => {
    const payload = { amount: 100, note: 'ünïcødé ✓' };
    const res = await sfetch(`${API}/api/echo`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    assert.equal(res.status, 200);
    assert.deepEqual((await res.json()).received, payload);
  });

  await test('concurrent requests share one registration', async () => {
    const results = await Promise.all(Array.from({ length: 10 }, () => sfetch(`${API}/api/hello`)));
    assert.ok(results.every((r) => r.status === 200));
  });

  // Capture what a browser sends, then try to reuse it like an attacker with curl/Postman.
  const signed = await client.signRequest('POST', `${API}/api/echo`, '{"amount":100}');
  const raw = (body, extra = {}) =>
    fetch(`${API}/api/echo`, {
      method: 'POST',
      headers: { ...signed.headers, 'Content-Type': 'application/json', ...extra },
      body,
    });

  await test('copied headers work exactly once', async () => {
    assert.equal((await raw('{"amount":100}')).status, 200);
  });
  await test('replaying copied headers is rejected (replay)', async () => {
    const res = await raw('{"amount":100}');
    assert.equal(res.status, 401);
    assert.equal(res.headers.get('x-shield-error'), 'replay');
  });
  await test('changing the body is rejected (signature)', async () => {
    const s = await client.signRequest('POST', `${API}/api/echo`, '{"amount":100}');
    const res = await fetch(`${API}/api/echo`, { method: 'POST', headers: s.headers, body: '{"amount":999}' });
    assert.equal(res.headers.get('x-shield-error'), 'signature');
  });
  await test('plain curl-style request is rejected (missing)', async () => {
    const res = await fetch(`${API}/api/hello`);
    assert.equal(res.status, 401);
    assert.equal(res.headers.get('x-shield-error'), 'missing');
  });
  await test('registration without browser Origin is rejected', async () => {
    const res = await fetch(`${API}/shield/register`, {
      method: 'POST',
      body: JSON.stringify({ publicKey: {}, platform: 'web' }),
    });
    assert.equal(res.status, 403);
  });
  await test('private key is not exportable', async () => {
    const s = await client.getSession();
    await assert.rejects(crypto.subtle.exportKey('jwk', s.keyPair.privateKey));
  });

  await test('server-rejected session triggers transparent re-register + retry', async () => {
    const s = await client.getSession();
    s.sessionId = 'revoked-session';
    const res = await sfetch(`${API}/api/hello`);
    assert.equal(res.status, 200);
    assert.notEqual((await client.getSession()).sessionId, 'revoked-session');
  });

  await test('axios adapter: GET with params + POST object', async () => {
    // In a browser, registration and axios share one User-Agent; mirror that here.
    const api = axios.create({ baseURL: API, headers: { 'User-Agent': 'node' } });
    attachShieldToAxios(api, new ShieldClient({ apiBase: API, fetch: browserFetch, store: new MemorySessionStore() }), axios.getAdapter);
    const get = await api.get('/api/hello', { params: { q: 'x y', page: 2 } });
    assert.deepEqual(get.data.query, { q: ['x y'], page: ['2'] });
    const post = await api.post('/api/echo', { hello: 'world' });
    assert.deepEqual(post.data.received, { hello: 'world' });
  });

  const fileBytes = new Uint8Array(4096).map((_, i) => (i * 7) % 256);
  const sha = async (u8) => Buffer.from(await crypto.subtle.digest('SHA-256', u8)).toString('hex');
  const makeForm = () => {
    const form = new FormData();
    form.append('caption', 'holiday ✓');
    form.append('photo', new File([fileBytes], 'beach.jpg', { type: 'image/jpeg' }));
    return form;
  };

  await test('file upload (FormData) is signed and parsed by Go ParseMultipartForm', async () => {
    const res = await sfetch(`${API}/api/upload`, { method: 'POST', body: makeForm() });
    assert.equal(res.status, 200, await res.clone().text());
    const out = await res.json();
    assert.deepEqual(out.fields, { caption: ['holiday ✓'] });
    assert.deepEqual(out.files.photo, { filename: 'beach.jpg', type: 'image/jpeg', size: 4096, sha256: await sha(fileBytes) });
  });

  await test('upload: a wrong Content-Type set by the caller is overridden with the signed boundary', async () => {
    const res = await sfetch(`${API}/api/upload`, { method: 'POST', body: makeForm(), headers: { 'Content-Type': 'multipart/form-data' } });
    assert.equal(res.status, 200, await res.clone().text());
  });

  await test('upload: swapping the file after signing is rejected (signature)', async () => {
    const s = await client.signRequest('POST', `${API}/api/upload`, makeForm());
    const evil = new Uint8Array(s.body);
    evil[evil.length - 100] ^= 0xff; // flip one byte inside the file
    const res = await fetch(`${API}/api/upload`, { method: 'POST', headers: { ...s.headers, 'Content-Type': s.contentType }, body: evil });
    assert.equal(res.headers.get('x-shield-error'), 'signature');
  });

  await test('axios: FormData upload', async () => {
    const api = axios.create({ baseURL: API, headers: { 'User-Agent': 'node' } });
    attachShieldToAxios(api, new ShieldClient({ apiBase: API, fetch: browserFetch, store: new MemorySessionStore() }), axios.getAdapter);
    const res = await api.post('/api/upload', makeForm());
    assert.equal(res.data.files.photo.sha256, await sha(fileBytes));
  });

  await test('requests to other origins are not signed', async () => {
    assert.equal(client.shouldSign('https://evil.example.com/api/hello'), false);
    assert.equal(client.shouldSign(`${API}/shield/register`), false);
  });

  console.log(`\n${passed} passed`);
} finally {
  server.kill();
}
