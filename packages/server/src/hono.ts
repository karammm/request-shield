/**
 * Hono adapter (Cloudflare Workers, Bun, Deno, Node).
 *
 *   import { Hono } from 'hono';
 *   import { honoShield, honoCors } from '@request-shield/server/hono';
 *
 *   const shield = honoShield(createShieldServer({ allowedOrigins: [...], verifyAttestation }));
 *   app.use('*', honoCors({ allowedOrigins: [...] }));
 *   app.post('/shield/register', shield.register);
 *   app.use('/api/*', shield.protect);
 *   app.post('/api/orders', async (c) => {
 *     const order = await c.req.json();        // body reading still works (Hono caches it)
 *     const session = c.get('shieldSession');
 *   });
 */
import type { ShieldRequest, ShieldServer, StoredSession } from './index.js';
import { corsHeaders, type CorsOptions } from './cors.js';

/* eslint-disable @typescript-eslint/no-explicit-any */
// Structural types so this module has no runtime dependency on hono.
type Ctx = any;
type Next = () => Promise<void>;

/** Declare on your app for typed access: `new Hono<{ Variables: ShieldVariables }>()`. */
export type ShieldVariables = { shieldSession: StoredSession };

function fromContext(c: Ctx): ShieldRequest {
  return {
    method: c.req.method,
    url: c.req.url,
    headers: c.req.raw.headers,
    // Read through HonoRequest so the body stays available to c.req.json() / parseBody() later.
    arrayBuffer: () => c.req.arrayBuffer(),
  };
}

export function honoShield(shield: ShieldServer) {
  const register = (c: Ctx) => shield.register(fromContext(c));

  const protect = async (c: Ctx, next: Next) => {
    if (c.req.method === 'OPTIONS') return next();
    const result = await shield.verify(fromContext(c));
    if (!result.ok) return result.response;
    c.set('shieldSession', result.session);
    await next();
  };

  return { register, protect };
}

/** CORS middleware with the shield headers allowed and X-Shield-Error exposed. */
export function honoCors(options: CorsOptions) {
  return async (c: Ctx, next: Next) => {
    const { preflight, headers } = corsHeaders(
      c.req.method,
      c.req.header('origin'),
      c.req.header('access-control-request-method'),
      options,
    );
    if (preflight) return new Response(null, { status: 204, headers });
    await next();
    for (const [k, v] of Object.entries(headers)) c.header(k, v, k === 'Vary' ? { append: true } : undefined);
  };
}
