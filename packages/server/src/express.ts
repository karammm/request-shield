/**
 * Express / Node `http` adapter.
 *
 *   import express from 'express';
 *   import { createShieldServer } from '@request-shield/server';
 *   import { expressShield } from '@request-shield/server/express';
 *
 *   const shield = expressShield(createShieldServer({ allowedOrigins: [...], verifyAttestation }));
 *   app.post('/shield/register', shield.register);
 *   app.use('/api', shield.protect);   // mount BEFORE express.json(); it parses JSON for you
 *
 * Inside protected routes: req.body (parsed JSON, or text), req.rawBody (exact bytes), req.shieldSession.
 */
import type { ShieldRequest, ShieldServer } from './index.js';
import { corsHeaders, type CorsOptions } from './cors.js';

/* eslint-disable @typescript-eslint/no-explicit-any */
type Req = any;
type Res = any;
type Next = (err?: unknown) => void;

async function readBody(req: Req, limit: number): Promise<Uint8Array> {
  if (req.rawBody instanceof Uint8Array) return req.rawBody;
  if (req.body instanceof Uint8Array) return req.body; // express.raw()
  if (req._body || req.readableEnded) {
    throw new Error(
      'request-shield: the request body was already consumed by another parser. Mount shield.protect before express.json(), ' +
        'or use express.json({ verify: (req, _res, buf) => { req.rawBody = buf } }).',
    );
  }
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limit) break;
    chunks.push(chunk);
  }
  const out = new Uint8Array(size);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

function toShieldRequest(req: Req, body: Uint8Array): ShieldRequest {
  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers as Record<string, string | string[] | undefined>)) {
    if (v !== undefined) headers.set(k, Array.isArray(v) ? v.join(', ') : v);
  }
  // originalUrl keeps the full path even when the middleware is mounted under a prefix.
  const path = req.originalUrl ?? req.url;
  return {
    method: req.method,
    url: `http://${req.headers.host ?? 'localhost'}${path}`,
    headers,
    arrayBuffer: async () => body.slice().buffer as ArrayBuffer,
  };
}

async function send(res: Res, response: Response) {
  res.statusCode = response.status;
  response.headers.forEach((v, k) => res.setHeader(k, v));
  res.end(new Uint8Array(await response.arrayBuffer()));
}

export function expressShield(shield: ShieldServer, options: { maxBodyBytes?: number } = {}) {
  const limit = (options.maxBodyBytes ?? 10 * 1024 * 1024) + 1;

  const register = async (req: Req, res: Res, next: Next) => {
    try {
      await send(res, await shield.register(toShieldRequest(req, await readBody(req, 64 * 1024))));
    } catch (e) {
      next(e);
    }
  };

  const protect = async (req: Req, res: Res, next: Next) => {
    if (req.method === 'OPTIONS') return next();
    try {
      const result = await shield.verify(toShieldRequest(req, await readBody(req, limit)));
      if (!result.ok) return send(res, result.response);

      const B = (globalThis as any).Buffer;
      req.rawBody = B ? B.from(result.body) : result.body;
      req.shieldSession = result.session;
      req._body = true; // tell body-parser the body is already handled
      const text = new TextDecoder().decode(result.body);
      if (result.body.length && /json/i.test(req.headers['content-type'] ?? '')) {
        try {
          req.body = JSON.parse(text);
        } catch {
          res.statusCode = 400;
          return res.end('invalid JSON');
        }
      } else {
        req.body = result.body.length ? text : undefined;
      }
      next();
    } catch (e) {
      next(e);
    }
  };

  return { register, protect };
}

/**
 * CORS for Express with the shield headers already allowed/exposed.
 *   app.use(expressCors({ allowedOrigins: ['https://app.example.com'] }));
 */
export function expressCors(options: CorsOptions) {
  return (req: Req, res: Res, next: Next) => {
    const { preflight, headers } = corsHeaders(req.method, req.headers.origin, req.headers['access-control-request-method'], options);
    for (const [k, v] of Object.entries(headers)) {
      if (k === 'Vary') res.setHeader('Vary', [res.getHeader('Vary'), v].filter(Boolean).join(', '));
      else res.setHeader(k, v);
    }
    if (preflight) {
      res.statusCode = 204;
      return res.end();
    }
    next();
  };
}
