// JS side of the cross-language test vectors (Go side: server/go/vectors_test.go).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { canonicalString, base64url } from '@request-shield/core';
import { createShieldServer, MemoryShieldStore } from '@request-shield/server';

const { publicKey, vectors } = JSON.parse(readFileSync(new URL('../testdata/vectors.json', import.meta.url)));
const store = new MemoryShieldStore();
await store.saveSession({ id: 'vector-session', publicKey, platform: 'web', expiresAt: 4102444800000 }, 1e12);

for (const v of vectors) {
  const body = Buffer.from(v.bodyBase64, 'base64');
  const hash = base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', body)));
  assert.equal(hash, v.bodyHash, `${v.name}: body hash`);
  assert.equal(canonicalString(v.method, v.pathAndQuery, v.timestamp, v.nonce, hash), v.canonical, `${v.name}: canonical`);

  const server = createShieldServer({ allowNoAttestation: true, store, bindUserAgent: false, now: () => Number(v.timestamp) });
  const req = new Request(`https://api.test${v.pathAndQuery}`, {
    method: v.method.toUpperCase(),
    body: body.length ? body : undefined,
    headers: { 'X-Shield-Session': 'vector-session', 'X-Shield-Timestamp': v.timestamp, 'X-Shield-Nonce': v.nonce, 'X-Shield-Signature': v.signature },
  });
  const res = await server.verify(req);
  assert.ok(res.ok, `${v.name}: node server rejected (${res.code}: ${res.reason})`);
}
console.log(`vectors (JS client + Node server): ${vectors.length} passed`);
