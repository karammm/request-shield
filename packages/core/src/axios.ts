import { isRetryableShieldError, resolveUrl, type ShieldClient, type SignableBody } from './client.js';

// Structural types so core has no hard dependency on axios.
/* eslint-disable @typescript-eslint/no-explicit-any */
type AxiosAdapter = (config: any) => Promise<any>;
interface AxiosInstanceLike {
  defaults: { adapter?: unknown };
  getUri(config?: any): string;
}

/**
 * Sign every axios request made through `instance`.
 *
 * Signing happens inside the adapter — i.e. after axios has run `transformRequest` —
 * so the signed bytes are exactly the bytes sent.
 *
 *   import axios from 'axios';
 *   const api = axios.create({ baseURL: 'https://api.example.com' });
 *   attachShieldToAxios(api, shieldClient, axios.getAdapter);
 */
export function attachShieldToAxios(
  instance: AxiosInstanceLike,
  client: ShieldClient,
  getAdapter: (adapter: any) => AxiosAdapter,
): void {
  const base = getAdapter(instance.defaults.adapter);

  const shielded = async (config: any, isRetry = false): Promise<any> => {
    const url = resolveUrl(instance.getUri(config));
    if (!client.shouldSign(url)) return base(config);

    const signed = await client.signRequest(config.method ?? 'get', url, config.data as SignableBody);
    for (const [k, v] of Object.entries(signed.headers)) setHeader(config.headers, k, v);
    if (signed.contentType && (signed.forceContentType || !getHeader(config.headers, 'content-type'))) {
      setHeader(config.headers, 'Content-Type', signed.contentType);
    }
    config.data = signed.body;

    try {
      return await base(config);
    } catch (err: any) {
      const res = err?.response;
      if (!isRetry && res?.status === 401 && isRetryableShieldError(getHeader(res.headers, 'x-shield-error'))) {
        await client.invalidate(signed.sessionId);
        return shielded(config, true);
      }
      throw err;
    }
  };

  instance.defaults.adapter = (config: any) => shielded(config);
}

function setHeader(headers: any, k: string, v: string) {
  if (typeof headers?.set === 'function') headers.set(k, v);
  else headers[k] = v;
}

function getHeader(headers: any, k: string): string | undefined {
  if (!headers) return undefined;
  if (typeof headers.get === 'function') return headers.get(k) ?? undefined;
  const hit = Object.keys(headers).find((h) => h.toLowerCase() === k.toLowerCase());
  return hit ? headers[hit] : undefined;
}
