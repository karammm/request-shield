/**
 * Express / Node `http` adapter.
 *
 *   import express from 'express';
 *   import { createShieldServer } from '@request-shield/server';
 *   import { expressShield, expressCors } from '@request-shield/server/express';
 *
 *   const shield = expressShield(createShieldServer({ allowedOrigins: [...], verifyAttestation }));
 *   app.use(expressCors({ allowedOrigins: [...] }));
 *   app.post('/shield/register', shield.register);
 *   app.use('/api', shield.protect);   // mount BEFORE express.json(); it parses the body for you
 *
 * Inside protected routes: req.body (parsed JSON, form fields, or text), req.files (uploads, as web File objects),
 * req.rawBody (exact bytes), req.shieldSession.
 */
import type { ShieldServer } from './index.js';
import { corsHeaders, type CorsOptions } from './cors.js';
import { decodeBody, readStream, toNodeBuffer, toShieldRequest } from './node.js';

/* eslint-disable @typescript-eslint/no-explicit-any */
type Req = any;
type Res = any;
type Next = (err?: unknown) => void;

async function readBody(req: Req, limit: number): Promise<Uint8Array> {
  if (req.rawBody instanceof Uint8Array) return req.rawBody; // NestJS rawBody, or express.json({ verify })
  if (req.body instanceof Uint8Array) return req.body; // express.raw()
  if (req._body || req.readableEnded) {
    throw new Error(
      'request-shield: the request body was already consumed by another parser. Mount shield.protect before express.json(), ' +
        'or use express.json({ verify: (req, _res, buf) => { req.rawBody = buf } }).',
    );
  }
  return readStream(req, limit);
}

/** originalUrl keeps the full path even when the middleware is mounted under a prefix. */
const pathOf = (req: Req) => req.originalUrl ?? req.url;

async function send(res: Res, response: Response) {
  res.statusCode = response.status;
  response.headers.forEach((v, k) => res.setHeader(k, v));
  res.end(new Uint8Array(await response.arrayBuffer()));
}

export function expressShield(shield: ShieldServer, options: { maxBodyBytes?: number } = {}) {
  const limit = options.maxBodyBytes ?? 10 * 1024 * 1024;

  const register = async (req: Req, res: Res, next: Next) => {
    try {
      const body = await readBody(req, 64 * 1024);
      await send(res, await shield.register(toShieldRequest(req.method, pathOf(req), req.headers, body)));
    } catch (e) {
      next(e);
    }
  };

  const protect = async (req: Req, res: Res, next: Next) => {
    if (req.method === 'OPTIONS') return next();
    try {
      const bytes = await readBody(req, limit);
      const result = await shield.verify(toShieldRequest(req.method, pathOf(req), req.headers, bytes));
      if (!result.ok) return send(res, result.response);

      req.rawBody = toNodeBuffer(result.body);
      req.shieldSession = result.session;
      req._body = true; // tell body-parser the body is already handled
      try {
        const decoded = await decodeBody(result.body, String(req.headers['content-type'] ?? ''), result.formData);
        req.body = decoded.body;
        if (decoded.files) req.files = decoded.files;
      } catch {
        res.statusCode = 400;
        return res.end('invalid request body');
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
