/**
 * NestJS guard (Express or Fastify platform).
 *
 *   // main.ts: rawBody is required so the guard can check the exact bytes that were signed
 *   const app = await NestFactory.create(AppModule, { rawBody: true });
 *   const shield = createShieldServer({ allowedOrigins: [...], verifyAttestation });
 *   app.use('/shield/register', expressShield(shield).register);   // Express platform
 *   app.useGlobalGuards(new ShieldGuard(shield, { exclude: (req) => req.url.startsWith('/health') }));
 *
 *   // or per controller:  @UseGuards(new ShieldGuard(shield))
 *
 * Handlers get req.shieldSession. For multipart uploads the guard parses the form itself
 * (fields in req.body, files in req.files as web File objects); don't add FileInterceptor.
 */
import { HttpException, type CanActivate, type ExecutionContext } from '@nestjs/common';
import type { ShieldServer } from './index.js';
import { isFormContentType, readStream, splitForm, toShieldRequest } from './node.js';

/* eslint-disable @typescript-eslint/no-explicit-any */

export interface ShieldGuardOptions {
  /** Return true to let a request through without verification (health checks, public routes). */
  exclude?: (req: any) => boolean;
  maxBodyBytes?: number;
}

function hasBody(req: any): boolean {
  const len = Number(req.headers['content-length'] ?? 0);
  return len > 0 || req.headers['transfer-encoding'] !== undefined;
}

export class ShieldGuard implements CanActivate {
  constructor(
    private readonly shield: ShieldServer,
    private readonly options: ShieldGuardOptions = {},
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    if (context.getType() !== 'http') return true;
    const http = context.switchToHttp();
    const req = http.getRequest();
    const res = http.getResponse();
    if (req.method === 'OPTIONS' || this.options.exclude?.(req)) return true;

    const raw = req.raw ?? req; // Fastify platform wraps the Node request
    const contentType = String(req.headers['content-type'] ?? '');
    let bytes: Uint8Array;
    if (req.rawBody instanceof Uint8Array) {
      bytes = req.rawBody;
    } else if (!hasBody(req)) {
      bytes = new Uint8Array();
    } else if (/^multipart\/form-data/i.test(contentType) && !raw.readableEnded) {
      // Nest's body parsers skip multipart, so the stream is still unread here.
      bytes = await readStream(raw, this.options.maxBodyBytes ?? 10 * 1024 * 1024);
    } else {
      throw new Error(
        'request-shield: request body is not available. Create the app with NestFactory.create(AppModule, { rawBody: true }).',
      );
    }

    const result = await this.shield.verify(toShieldRequest(req.method, req.originalUrl ?? raw.url ?? req.url, req.headers, bytes));
    if (!result.ok) {
      const setHeader = typeof res.setHeader === 'function' ? res.setHeader.bind(res) : res.header.bind(res);
      result.response.headers.forEach((v, k) => {
        if (k.toLowerCase() !== 'content-type') setHeader(k, v);
      });
      throw new HttpException(await result.response.json(), result.response.status);
    }

    req.shieldSession = result.session;
    if (bytes.length && isFormContentType(contentType) && !req.rawBody) {
      const { fields, files } = splitForm(await result.formData());
      req.body = fields;
      req.files = files;
    }
    return true;
  }
}
