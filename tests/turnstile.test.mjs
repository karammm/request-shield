// Unit test for createTurnstileTokenProvider with a fake window.turnstile.
import assert from 'node:assert/strict';
import { createTurnstileTokenProvider } from '@request-shield/core';

let n = 0;
const calls = [];
let params;
globalThis.turnstile = {
  render(container, p) { params = p; calls.push('render'); return 'w1'; },
  reset(id) { calls.push(`reset:${id}`); },
  execute(id) { calls.push(`execute:${id}`); queueMicrotask(() => params.callback(`token-${++n}`)); },
};

const get = createTurnstileTokenProvider({ siteKey: 'site', action: 'register', container: {} });
assert.equal(await get(), 'token-1');
assert.equal(await get(), 'token-2');
assert.deepEqual(calls, ['render', 'execute:w1', 'reset:w1', 'execute:w1']);
assert.equal(params.sitekey, 'site');
assert.equal(params.execution, 'execute');
assert.equal(params.appearance, 'interaction-only');

// concurrent callers each get their own token
const [a, b] = await Promise.all([get(), get()]);
assert.notEqual(a, b);

// errors and timeouts reject
globalThis.turnstile.execute = () => queueMicrotask(() => params['error-callback']('300030'));
await assert.rejects(get(), /Turnstile error 300030/);
globalThis.turnstile.execute = () => {};
const slow = createTurnstileTokenProvider({ siteKey: 's', container: {}, timeoutMs: 50 });
await assert.rejects(slow(), /timed out/);
console.log('turnstile helper: 5 passed');
