// Generates testdata/vectors.json: fixed requests signed with a fixed TEST key.
// Every implementation (JS client, Node server, Go server) must agree on these.
// Re-run only if the protocol changes: node scripts/generate-vectors.mjs
import { writeFileSync } from 'node:fs';
import { canonicalString, base64url } from '@request-shield/core';

const enc = new TextEncoder();
const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
const pub = await crypto.subtle.exportKey('jwk', kp.publicKey);

const cases = [
  { name: 'GET with query, empty body', method: 'GET', path: '/api/users?page=2&sort=-name', body: '' },
  { name: 'POST JSON with unicode', method: 'POST', path: '/api/transfer', body: '{"to":"zoë","amount":100,"note":"✓ ünïcødé"}' },
  { name: 'lowercase method is uppercased', method: 'put', path: '/api/items/42', body: 'plain text body' },
  { name: 'percent-encoded path and query', method: 'DELETE', path: '/api/a%20b/c?q=%E2%9C%93&x=1+2', body: '' },
  { name: 'binary body', method: 'POST', path: '/api/upload', bodyBytes: [0, 1, 2, 254, 255, 10, 13] },
];

const vectors = [];
let ts = 1800000000000;
for (const c of cases) {
  const bytes = c.bodyBytes ? new Uint8Array(c.bodyBytes) : enc.encode(c.body);
  const timestamp = String(ts++);
  const nonce = base64url(crypto.getRandomValues(new Uint8Array(16)));
  const bodyHash = base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)));
  const canonical = canonicalString(c.method, c.path, timestamp, nonce, bodyHash);
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, kp.privateKey, enc.encode(canonical));
  vectors.push({
    name: c.name, method: c.method, pathAndQuery: c.path,
    bodyBase64: Buffer.from(bytes).toString('base64'),
    timestamp, nonce, bodyHash, canonical, signature: base64url(new Uint8Array(sig)),
  });
}
const out = {
  description: 'request-shield RS1 signing test vectors. The key is a throwaway TEST key; never use it for anything else.',
  publicKey: { kty: pub.kty, crv: pub.crv, x: pub.x, y: pub.y },
  vectors,
};
writeFileSync('testdata/vectors.json', JSON.stringify(out, null, 2) + '\n');
console.log(`wrote ${vectors.length} vectors`);
