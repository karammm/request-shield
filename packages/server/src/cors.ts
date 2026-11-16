import { SHIELD_ERROR_HEADER, SHIELD_HEADERS } from '@request-shield/core';

/** The shield headers are always allowed on requests, and X-Shield-Error is always exposed on responses. */
export interface CorsOptions {
  allowedOrigins: string[];
  /** Extra request headers. Default: Content-Type, Authorization. */
  allowHeaders?: string[];
  /** Default: GET, POST, PUT, PATCH, DELETE, OPTIONS. */
  allowMethods?: string[];
  exposeHeaders?: string[];
  allowCredentials?: boolean;
  /** Preflight cache in seconds. Default 600. */
  maxAge?: number;
}

export interface CorsResult {
  /** True for a preflight (OPTIONS + Access-Control-Request-Method): answer 204 with `headers` and stop. */
  preflight: boolean;
  headers: Record<string, string>;
}

/** Framework-neutral: compute the CORS headers for a request. */
export function corsHeaders(
  method: string,
  origin: string | null | undefined,
  requestMethodHeader: string | null | undefined,
  options: CorsOptions,
): CorsResult {
  const headers: Record<string, string> = {};
  const allowed = !!origin && options.allowedOrigins.includes(origin);
  if (origin) headers['Vary'] = 'Origin';
  if (allowed) {
    headers['Access-Control-Allow-Origin'] = origin!;
    headers['Access-Control-Expose-Headers'] = [SHIELD_ERROR_HEADER, ...(options.exposeHeaders ?? [])].join(', ');
    if (options.allowCredentials) headers['Access-Control-Allow-Credentials'] = 'true';
  }
  const preflight = method.toUpperCase() === 'OPTIONS' && !!requestMethodHeader;
  if (preflight && allowed) {
    headers['Access-Control-Allow-Methods'] = (options.allowMethods ?? ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']).join(', ');
    headers['Access-Control-Allow-Headers'] = [
      ...(options.allowHeaders ?? ['Content-Type', 'Authorization']),
      ...Object.values(SHIELD_HEADERS),
    ].join(', ');
    headers['Access-Control-Max-Age'] = String(options.maxAge ?? 600);
  }
  return { preflight, headers };
}

/**
 * Wrap a Fetch-API handler (Cloudflare Workers, Bun, Deno) with CORS.
 *   export default { fetch: withCors(handler, { allowedOrigins: ['https://app.example.com'] }) }
 */
export function withCors<A extends unknown[]>(
  handler: (request: Request, ...rest: A) => Response | Promise<Response>,
  options: CorsOptions,
): (request: Request, ...rest: A) => Promise<Response> {
  return async (request, ...rest) => {
    const { preflight, headers } = corsHeaders(
      request.method,
      request.headers.get('origin'),
      request.headers.get('access-control-request-method'),
      options,
    );
    if (preflight) return new Response(null, { status: 204, headers });
    const res = await handler(request, ...rest);
    // Responses from fetch() have immutable headers; copy into a new Response.
    const out = new Response(res.body, res);
    for (const [k, v] of Object.entries(headers)) {
      if (k === 'Vary') out.headers.append(k, v);
      else out.headers.set(k, v);
    }
    return out;
  };
}
