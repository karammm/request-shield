// The same end-to-end checks against the Hono, Fastify and NestJS adapters.
import 'reflect-metadata';
import assert from 'node:assert/strict';
import { ShieldClient, MemorySessionStore, createShieldFetch } from '@request-shield/core';
import { createShieldServer } from '@request-shield/server';

const ORIGIN = 'http://localhost:5173';
const newServer = () => createShieldServer({ allowedOrigins: [ORIGIN], allowNoAttestation: true });
let passed = 0;

/** Every framework app exposes: POST /shield/register, GET /api/hello, POST /api/echo, POST /api/upload. */
async function suite(name, API, transport = fetch) {
  const net = (url, init = {}) => transport(url, { ...init, headers: { 'User-Agent': 'test', ...Object.fromEntries(new Headers(init.headers)), Origin: ORIGIN } });
  const client = new ShieldClient({ apiBase: API, fetch: net, store: new MemorySessionStore() });
  const sfetch = createShieldFetch(client, net);

  const hello = await sfetch(`${API}/api/hello?q=a%20b`);
  assert.equal(hello.status, 200, `${name} GET: ${await hello.clone().text()}`);
  assert.equal((await hello.json()).platform, 'web');

  const echo = await sfetch(`${API}/api/echo`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ n: 1, s: 'ü' }) });
  assert.ok(echo.ok, `${name} POST ${echo.status}: ${await echo.clone().text()}`); // NestJS answers POST with 201
  assert.deepEqual((await echo.json()).received, { n: 1, s: 'ü' });

  const form = new FormData();
  form.append('caption', 'hi');
  form.append('photo', new File([new Uint8Array([1, 2, 3, 4, 5, 255])], 'p.png', { type: 'image/png' }));
  const up = await sfetch(`${API}/api/upload`, { method: 'POST', body: form });
  assert.ok(up.ok, `${name} upload ${up.status}: ${await up.clone().text()}`);
  assert.deepEqual(await up.json(), { caption: 'hi', file: { name: 'p.png', size: 6 } });

  const signed = await client.signRequest('POST', `${API}/api/echo`, '{"n":1}');
  const raw = (body) => net(`${API}/api/echo`, { method: 'POST', headers: { ...signed.headers, 'Content-Type': 'application/json' }, body });
  assert.ok((await raw('{"n":1}')).ok);
  const replay = await raw('{"n":1}');
  assert.equal(replay.status, 401, `${name} replay status`);
  assert.equal(replay.headers.get('x-shield-error'), 'replay');

  const s2 = await client.signRequest('POST', `${API}/api/echo`, '{"n":1}');
  const tampered = await net(`${API}/api/echo`, { method: 'POST', headers: { ...s2.headers, 'Content-Type': 'application/json' }, body: '{"n":2}' });
  assert.equal(tampered.headers.get('x-shield-error'), 'signature');

  const unsigned = await net(`${API}/api/hello`);
  assert.equal(unsigned.status, 401);
  assert.equal(unsigned.headers.get('x-shield-error'), 'missing');

  passed++;
  console.log(`  ✓ ${name}: signed GET/JSON/upload pass; replay, tampering and unsigned are rejected`);
}

// ---------------- Hono ----------------
{
  const { Hono } = await import('hono');
  const { honoShield, honoCors } = await import('@request-shield/server/hono');
  const shield = honoShield(newServer());
  const app = new Hono();
  app.use('*', honoCors({ allowedOrigins: [ORIGIN] }));
  app.post('/shield/register', shield.register);
  app.use('/api/*', shield.protect);
  app.get('/api/hello', (c) => c.json({ q: c.req.query('q'), platform: c.get('shieldSession').platform }));
  app.post('/api/echo', async (c) => c.json({ received: await c.req.json() }));
  app.post('/api/upload', async (c) => {
    const body = await c.req.parseBody();
    return c.json({ caption: body.caption, file: { name: body.photo.name, size: body.photo.size } });
  });
  // Hono runs on the Fetch API: route requests straight into app.fetch, as Workers/Bun/Deno would.
  await suite('Hono', 'https://api.test', (url, init) => app.fetch(new Request(url, init)));

  const pre = await app.fetch(new Request('https://api.test/api/echo', { method: 'OPTIONS', headers: { Origin: ORIGIN, 'Access-Control-Request-Method': 'POST' } }));
  assert.equal(pre.status, 204);
  assert.match(pre.headers.get('access-control-allow-headers'), /X-Shield-Signature/);
  passed++;
  console.log('  ✓ Hono: honoCors preflight');
}

// ---------------- Fastify ----------------
{
  const Fastify = (await import('fastify')).default;
  const { fastifyShield } = await import('@request-shield/server/fastify');
  const shield = fastifyShield(newServer());
  const app = Fastify();
  app.post('/shield/register', shield.register);
  app.register(async (api) => {
    await api.register(shield.protect);
    api.get('/hello', async (req) => ({ q: req.query.q, platform: req.shieldSession.platform }));
    api.post('/echo', async (req) => ({ received: req.body }));
    api.post('/upload', async (req) => ({ caption: req.body.caption, file: { name: req.files.photo.name, size: req.files.photo.size } }));
  }, { prefix: '/api' });
  app.get('/public', async () => ({ open: true })); // outside the protected scope
  await app.listen({ port: 0, host: '127.0.0.1' });
  const API = `http://127.0.0.1:${app.server.address().port}`;
  try {
    await suite('Fastify', API);
    assert.deepEqual(await (await fetch(`${API}/public`)).json(), { open: true });
    passed++;
    console.log('  ✓ Fastify: routes outside the protected scope stay public');
  } finally {
    await app.close();
  }
}

// ---------------- NestJS (Express platform) ----------------
{
  const { Controller, Get, Post, Req, Module } = await import('@nestjs/common');
  const { NestFactory } = await import('@nestjs/core');
  const { ShieldGuard } = await import('@request-shield/server/nestjs');
  const { expressShield } = await import('@request-shield/server/express');

  // Decorators applied by hand (this test is plain JS).
  class ApiController {
    hello(req) { return { q: req.query.q, platform: req.shieldSession.platform }; }
    echo(req) { return { received: req.body }; }
    upload(req) { return { caption: req.body.caption, file: { name: req.files.photo.name, size: req.files.photo.size } }; }
    health() { return { ok: true }; }
  }
  const P = ApiController.prototype;
  const route = (deco, method) => { Req()(P, method, 0); deco(P, method, Object.getOwnPropertyDescriptor(P, method)); };
  route(Get('hello'), 'hello');
  route(Post('echo'), 'echo');
  route(Post('upload'), 'upload');
  Get('health')(P, 'health', Object.getOwnPropertyDescriptor(P, 'health'));
  Controller('api')(ApiController);
  class AppModule {}
  Module({ controllers: [ApiController] })(AppModule);

  const server = newServer();
  const app = await NestFactory.create(AppModule, { rawBody: true, logger: false });
  app.use('/shield/register', expressShield(server).register);
  app.useGlobalGuards(new ShieldGuard(server, { exclude: (req) => req.url === '/api/health' }));
  await app.listen(0, '127.0.0.1');
  const API = (await app.getUrl()).replace('[::1]', '127.0.0.1');
  try {
    await suite('NestJS', API);
    assert.deepEqual(await (await fetch(`${API}/api/health`)).json(), { ok: true });
    passed++;
    console.log('  ✓ NestJS: exclude() keeps chosen routes public');
  } finally {
    await app.close();
  }
}

console.log(`frameworks: ${passed} passed`);
