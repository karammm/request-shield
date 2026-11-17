/**
 * Fastify adapter.
 *
 *   import Fastify from 'fastify';
 *   import { fastifyShield } from '@request-shield/server/fastify';
 *
 *   const shield = fastifyShield(createShieldServer({ allowedOrigins: [...], verifyAttestation }));
 *   app.post('/shield/register', shield.register);
 *   app.register(async (api) => {
 *     await api.register(shield.protect);     // applies to every route in this scope
 *     api.post('/orders', async (req) => { req.body; req.files; req.shieldSession; });
 *   }, { prefix: '/api' });
 *
 * `protect` replaces the scope's body parsers with a raw-bytes parser (the signature covers exact bytes),
 * then decodes the verified body for you: JSON → object, forms/uploads → fields + req.files, otherwise text.
 */
import type { ShieldServer } from './index.js';
import { corsHeaders, type CorsOptions } from './cors.js';
import { decodeBody, toNodeBuffer, toShieldRequest } from './node.js';

/* eslint-disable @typescript-eslint/no-explicit-any */
type Instance = any;
type Request = any;
type Reply = any;

async function send(reply: Reply, response: Response) {
  const headers: Record<string, string> = {};
  response.headers.forEach((v, k) => (headers[k] = v));
  return reply.code(response.status).headers(headers).send(toNodeBuffer(new Uint8Array(await response.arrayBuffer())));
}

function bodyBytes(body: unknown): Uint8Array {
  if (body instanceof Uint8Array) return body;
  if (body === undefined || body === null) return new Uint8Array();
  if (typeof body === 'string') return new TextEncoder().encode(body);
  // Parsed by Fastify's default JSON parser (register route outside the protected scope).
  return new TextEncoder().encode(JSON.stringify(body));
}

export function fastifyShield(shield: ShieldServer, options: { maxBodyBytes?: number } = {}) {
  const bodyLimit = options.maxBodyBytes ?? 10 * 1024 * 1024;

  const register = async (request: Request, reply: Reply) =>
    send(reply, await shield.register(toShieldRequest(request.method, request.raw.url, request.headers, bodyBytes(request.body))));

  async function protect(scope: Instance) {
    scope.removeAllContentTypeParsers();
    scope.addContentTypeParser('*', { parseAs: 'buffer', bodyLimit }, (_req: Request, body: Uint8Array, done: any) =>
      done(null, body),
    );
    scope.addHook('preHandler', async (request: Request, reply: Reply) => {
      if (request.method === 'OPTIONS') return;
      const bytes = bodyBytes(request.body);
      const result = await shield.verify(toShieldRequest(request.method, request.raw.url, request.headers, bytes));
      if (!result.ok) return send(reply, result.response);

      request.rawBody = toNodeBuffer(result.body);
      request.shieldSession = result.session;
      try {
        const decoded = await decodeBody(result.body, String(request.headers['content-type'] ?? ''), result.formData);
        request.body = decoded.body;
        if (decoded.files) request.files = decoded.files;
      } catch {
        return reply.code(400).send({ error: 'invalid request body' });
      }
    });
  }
  // Like fastify-plugin: apply the hook and parser to the scope that registers this plugin.
  (protect as any)[Symbol.for('skip-override')] = true;
  (protect as any)[Symbol.for('fastify.display-name')] = 'request-shield';

  return { register, protect };
}

/** CORS hook with the shield headers allowed and X-Shield-Error exposed: `app.addHook('onRequest', fastifyCors({...}))`. */
export function fastifyCors(options: CorsOptions) {
  return async (request: Request, reply: Reply) => {
    const { preflight, headers } = corsHeaders(
      request.method,
      request.headers.origin,
      request.headers['access-control-request-method'],
      options,
    );
    reply.headers(headers);
    if (preflight) return reply.code(204).send();
  };
}
