import { ShieldClient, MemorySessionStore, createShieldFetch, canonicalString, base64url, SHIELD_HEADERS } from '@request-shield/core';
import { createShieldServer } from '@request-shield/server';

const API = 'https://api.example.com';
const UA = navigator.userAgent;
const enc = new TextEncoder();
const $ = (s) => document.querySelector(s);

// ---------------- the "server" (runs in this tab for the demo) ----------------
let clockShift = 0; // used by the "2 minutes later" attack
let lastReason = '';
let server;
let client;
let shieldFetch;
let lastApp = null; // exactly what the app sent most recently (what "Copy as cURL" would copy)

function boot() {
  server = createShieldServer({
    allowedOrigins: [location.origin],
    allowNoAttestation: true, // demo only; production uses turnstileVerifier()
    now: () => Date.now() + clockShift,
    onReject: (_code, _req, reason) => (lastReason = reason),
  });
  client = new ShieldClient({ apiBase: API, fetch: (u, i) => network(u, i, 'app'), store: new MemorySessionStore() });
  shieldFetch = createShieldFetch(client, (u, i) => network(u, i, 'app'));
  lastApp = null;
}

async function routeApi(req, body) {
  const url = new URL(req.url);
  if (req.method === 'POST' && url.pathname === '/api/transfer') {
    const data = JSON.parse(new TextDecoder().decode(body));
    return Response.json({ ok: true, message: `Sent ${data.amount} to ${data.to}` });
  }
  return Response.json({ error: 'not found' }, { status: 404 });
}

/**
 * Fake network between the page and the in-page server. Headers created with `new Headers()` may carry
 * Origin/User-Agent, so we can show exactly what a browser sends versus what a script sends.
 */
async function network(input, init = {}, who) {
  const url = new URL(typeof input === 'string' ? input : input.href);
  const headers = new Headers(init.headers);
  if (who === 'app') {
    headers.set('Origin', location.origin);
    headers.set('User-Agent', UA);
  }
  const body = init.body == null ? new Uint8Array() : typeof init.body === 'string' ? enc.encode(init.body) : new Uint8Array(init.body);
  const method = (init.method ?? 'GET').toUpperCase();
  const req = { method, url: url.href, headers, arrayBuffer: async () => body.slice().buffer };

  if (who === 'app' && url.pathname.startsWith('/api/')) {
    lastApp = { method, url: url.href, headers: Object.fromEntries(headers), body: new TextDecoder().decode(body) };
  }

  await new Promise((r) => setTimeout(r, 180));
  lastReason = '';
  let res;
  if (url.pathname === '/shield/register') {
    res = await server.register(req);
  } else {
    const v = await server.verify(req);
    res = v.ok ? await routeApi(req, v.body) : v.response;
  }
  log(who, method, url.pathname, res.status, res.headers.get('X-Shield-Error'), lastReason, url.pathname === '/shield/register');
  return res;
}

// ---------------- UI ----------------
function log(who, method, path, status, code, reason, isRegister) {
  const tbody = $('#log');
  tbody.querySelector('.empty')?.remove();
  const ok = status < 400;
  const tr = document.createElement('tr');
  tr.className = ok ? 'ok' : 'bad';
  const whoLabel = who === 'app' ? '<span class="who who-app">App</span>' : '<span class="who who-bad">Attacker</span>';
  const why = ok ? (isRegister ? 'Key registered, session issued' : 'Signature valid, nonce unused') : reason;
  tr.innerHTML = `<td>${whoLabel}</td><td><code>${method} ${path}</code></td>
    <td><span class="badge ${ok ? 'badge-ok' : 'badge-bad'}">${status}${code ? ' ' + code : ''}</span></td><td></td>`;
  tr.lastElementChild.textContent = why;
  tbody.prepend(tr);
}

function shellQuote(s) {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

function renderCurl() {
  if (!lastApp) return;
  const lines = [`curl ${shellQuote(lastApp.url)} -X ${lastApp.method}`];
  for (const [k, v] of Object.entries(lastApp.headers)) lines.push(`  -H ${shellQuote(`${k}: ${v}`)}`);
  if (lastApp.body) lines.push(`  --data-raw ${shellQuote(lastApp.body)}`);
  $('#curl').textContent = lines.join(' \\\n');
  document.querySelectorAll('.attack[disabled]').forEach((b) => (b.disabled = false));
}

function showResult(el, status, text) {
  el.hidden = false;
  el.className = `result ${status < 400 ? 'result-ok' : 'result-bad'}`;
  el.textContent = text;
}

$('#transfer').addEventListener('submit', async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  const btn = e.target.querySelector('button');
  btn.disabled = true;
  try {
    const res = await shieldFetch(`${API}/api/transfer`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ to: fd.get('to'), amount: Number(fd.get('amount')) }),
    });
    const data = await res.json();
    showResult($('#app-result'), res.status, res.ok ? `✓ ${res.status}: ${data.message}` : `✗ ${res.status}: ${data.error}`);
    $('#signed-box').hidden = false;
    $('#signed-headers').textContent = Object.values(SHIELD_HEADERS)
      .map((h) => `${h}: ${lastApp.headers[h.toLowerCase()]}`)
      .join('\n');
    renderCurl();
  } finally {
    btn.disabled = false;
  }
});

const attacks = {
  // Copy as cURL includes the browser's own User-Agent and Origin, so the copy carries them too.
  replay: () => network(lastApp.url, { method: lastApp.method, headers: lastApp.headers, body: lastApp.body }, 'attacker'),
  tamper: () => {
    const body = JSON.stringify({ ...JSON.parse(lastApp.body), amount: 10000 });
    return network(lastApp.url, { method: lastApp.method, headers: lastApp.headers, body }, 'attacker');
  },
  late: async () => {
    clockShift = 2 * 60_000;
    try {
      return await network(lastApp.url, { method: lastApp.method, headers: lastApp.headers, body: lastApp.body }, 'attacker');
    } finally {
      clockShift = 0;
    }
  },
  'curl-ua': () =>
    network(lastApp.url, { method: lastApp.method, headers: { ...lastApp.headers, 'user-agent': 'curl/8.7.1' }, body: lastApp.body }, 'attacker'),
  forge: async () => {
    // Attacker builds a perfectly-formed signature over a fresh request with a key they control.
    const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
    const ts = String(Date.now());
    const nonce = base64url(crypto.getRandomValues(new Uint8Array(16)));
    const body = JSON.stringify({ to: 'mallory', amount: 10000 });
    const hash = base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(body))));
    const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, kp.privateKey, enc.encode(canonicalString('POST', '/api/transfer', ts, nonce, hash)));
    const headers = { ...lastApp.headers, 'x-shield-timestamp': ts, 'x-shield-nonce': nonce, 'x-shield-signature': base64url(new Uint8Array(sig)) };
    return network(lastApp.url, { method: 'POST', headers, body }, 'attacker');
  },
  unsigned: () =>
    network(`${API}/api/transfer`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'user-agent': 'curl/8.7.1', 'x-client-type': 'web' },
      body: JSON.stringify({ to: 'mallory', amount: 10000 }),
    }, 'attacker'),
  register: () =>
    network(`${API}/shield/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'user-agent': 'curl/8.7.1' },
      body: JSON.stringify({ publicKey: { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' }, platform: 'web' }),
    }, 'attacker'),
};

document.querySelectorAll('.attack').forEach((btn) => {
  btn.addEventListener('click', async () => {
    const kind = btn.dataset.attack;
    btn.classList.remove('hit', 'blocked');
    if (kind === 'export') {
      const session = await client.getSession();
      try {
        await crypto.subtle.exportKey('jwk', session.keyPair.privateKey);
        btn.querySelector('span').textContent = 'Exported?!';
        btn.classList.add('hit');
      } catch (e) {
        btn.querySelector('span').textContent = `Blocked by the browser: ${e.name}`;
        btn.classList.add('blocked');
        log('attacker', 'exportKey', '(private key)', 403, 'blocked', `Browser refused: ${e.message}`);
      }
      return;
    }
    const res = await attacks[kind]();
    btn.classList.add(res.ok ? 'hit' : 'blocked');
    btn.querySelector('span').textContent = res.ok
      ? `Got through (${res.status})`
      : `Rejected: ${res.status} ${res.headers.get('X-Shield-Error')}`;
  });
});

$('#reset').addEventListener('click', () => {
  boot();
  $('#log').innerHTML = '<tr class="empty"><td colspan="4">No requests yet.</td></tr>';
  $('#curl').textContent = 'Send a transfer from the app first →';
  $('#app-result').hidden = true;
  $('#signed-box').hidden = true;
  document.querySelectorAll('.attack').forEach((b) => {
    b.classList.remove('hit', 'blocked');
    b.querySelector('span').textContent = b.dataset.original;
    if (!['unsigned', 'register', 'export'].includes(b.dataset.attack)) b.disabled = true;
  });
});
document.querySelectorAll('.attack').forEach((b) => (b.dataset.original = b.querySelector('span').textContent));

boot();
