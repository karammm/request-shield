// Runs the Angular interceptor through a real HttpClient (FetchBackend) against the Go example server.
import '@angular/compiler';
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import { createEnvironmentInjector, Injector, NgZone, ɵNoopNgZone, ɵINJECTOR_SCOPE, provideZonelessChangeDetection } from '@angular/core';
import { HttpClient, provideHttpClient, withFetch, withInterceptors } from '@angular/common/http';
import { firstValueFrom } from 'rxjs';
import { provideRequestShield, requestShieldInterceptor, REQUEST_SHIELD, MemorySessionStore } from '@request-shield/angular';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const PORT = 18788, API = `http://127.0.0.1:${PORT}`, ORIGIN = 'http://localhost:4200';
const bin = join(mkdtempSync(join(tmpdir(), 'rs-')), 'server');
execFileSync('go', ['build', '-o', bin, './example'], { cwd: join(root, 'server/go'), stdio: 'inherit' });
const server = spawn(bin, [], { env: { ...process.env, PORT: String(PORT), SHIELD_DEV: '1', ALLOWED_ORIGINS: ORIGIN }, stdio: 'ignore' });

try {
  for (let i = 0; ; i++) { try { await fetch(API); break; } catch { if (i > 50) throw new Error('no server'); await new Promise(r => setTimeout(r, 100)); } }

  const parent = Injector.create({ providers: [{ provide: NgZone, useValue: new ɵNoopNgZone() }] });
  const env = createEnvironmentInjector([
    { provide: ɵINJECTOR_SCOPE, useValue: 'root' }, // act as the app root injector, like bootstrapApplication
    provideZonelessChangeDetection(),
    provideRequestShield({
      apiBase: API,
      store: new MemorySessionStore(),
      fetch: (u, init = {}) => fetch(u, { ...init, headers: { ...init.headers, Origin: ORIGIN } }),
    }),
    provideHttpClient(withFetch(), withInterceptors([requestShieldInterceptor])),
  ], parent);
  const http = env.get(HttpClient);

  const hello = await firstValueFrom(http.get(`${API}/api/hello`, { params: { q: 'a b', n: 1 } }));
  assert.deepEqual(hello.query, { q: ['a b'], n: ['1'] });
  console.log('  ✓ Angular GET with HttpParams');

  const echo = await firstValueFrom(http.post(`${API}/api/echo`, { user: 'ü', items: [1, 2] }));
  assert.deepEqual(echo.received, { user: 'ü', items: [1, 2] });
  console.log('  ✓ Angular POST object body (JSON content-type preserved)');

  const form = new FormData();
  form.append('caption', 'from angular');
  form.append('photo', new File([new Uint8Array([1, 2, 3, 13, 10, 255])], 'a.bin', { type: 'application/octet-stream' }));
  const up = await firstValueFrom(http.post(`${API}/api/upload`, form));
  assert.deepEqual(up.fields, { caption: ['from angular'] });
  assert.equal(up.files.photo.size, 6);
  console.log('  ✓ Angular FormData upload');

  const client = env.get(REQUEST_SHIELD);
  (await client.getSession()).sessionId = 'revoked';
  await firstValueFrom(http.get(`${API}/api/hello`));
  assert.notEqual((await client.getSession()).sessionId, 'revoked');
  console.log('  ✓ Angular re-register + retry on rejected session');

  console.log('\nangular: 4 passed');
} finally { server.kill(); }
