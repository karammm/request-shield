import {
  isRetryableShieldError,
  resolveUrl,
  SHIELD_ERROR_HEADER,
  type ShieldClient,
  type SignableBody,
} from './client.js';

/**
 * Returns a drop-in `fetch` that signs requests to your API origin
 * and transparently re-registers + retries once if the session was rejected.
 */
export function createShieldFetch(client: ShieldClient, baseFetch?: typeof fetch): typeof fetch {
  const f = baseFetch ?? globalThis.fetch.bind(globalThis);

  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const req = typeof Request !== 'undefined' && input instanceof Request ? input : null;
    const url = resolveUrl(req ? req.url : input instanceof URL ? input.href : String(input));
    if (!client.shouldSign(url)) return f(input, init);

    const method = (init?.method ?? req?.method ?? 'GET').toUpperCase();
    let body: SignableBody;
    if (init && 'body' in init) body = init.body as SignableBody;
    else if (req && method !== 'GET' && method !== 'HEAD') body = await req.clone().arrayBuffer();

    const baseHeaders = new Headers(req?.headers);
    new Headers(init?.headers).forEach((v, k) => baseHeaders.set(k, v));

    const baseInit: RequestInit = req
      ? { credentials: req.credentials, mode: req.mode, cache: req.cache, redirect: req.redirect, signal: req.signal }
      : {};

    const attempt = async (isRetry: boolean): Promise<Response> => {
      const signed = await client.signRequest(method, url, body);
      const headers = new Headers(baseHeaders);
      for (const [k, v] of Object.entries(signed.headers)) headers.set(k, v);
      if (signed.contentType && (signed.forceContentType || !headers.has('content-type'))) {
        headers.set('content-type', signed.contentType);
      }

      const res = await f(url.href, { ...baseInit, ...init, method, headers, body: signed.body });
      if (!isRetry && res.status === 401 && isRetryableShieldError(res.headers.get(SHIELD_ERROR_HEADER))) {
        await client.invalidate(signed.sessionId);
        return attempt(true);
      }
      return res;
    };

    return attempt(false);
  };
}
