/**
 * Server-side verifier for @request-shield clients, built on Web standards (WebCrypto + Fetch API types),
 * so it runs on Node 20+, Bun, Deno and Cloudflare Workers. Mirrors the Go verifier in server/go.
 */
import { canonicalString, SHIELD_ERROR_HEADER, SHIELD_HEADERS } from '@request-shield/core';

export { SHIELD_ERROR_HEADER, SHIELD_HEADERS };

/** Request headers your CORS config must allow. */
export const SHIELD_REQUEST_HEADERS = Object.values(SHIELD_HEADERS);

export type ShieldErrorCode =
  | 'missing'
  | 'session'
  | 'skew'
  | 'signature'
  | 'replay'
  | 'body'
  | 'origin'
  | 'attestation'
  | 'bad_request';

/** Anything shaped like a Fetch `Request`. A real `Request` works as-is. */
export interface ShieldRequest {
  method: string;
  url: string;
  headers: { get(name: string): string | null };
  arrayBuffer(): Promise<ArrayBuffer>;
}

export interface PublicKeyJwk {
  kty: string;
  crv: string;
  x: string;
  y: string;
}

export interface RegisterRequest {
  publicKey: PublicKeyJwk;
  attestation?: string;
  platform: string;
}

export interface StoredSession {
  id: string;
  publicKey: PublicKeyJwk;
  platform: string;
  userAgentHash?: string;
  /** unix ms */
  expiresAt: number;
}

/**
 * Sessions + used nonces. The default MemoryShieldStore is per-process; with several
 * instances implement this on Redis (SET key 1 NX PX <ttl> for nonces).
 */
export interface ShieldStore {
  saveSession(session: StoredSession, ttlMs: number): Promise<void>;
  getSession(id: string): Promise<StoredSession | null>;
  /** Record the nonce; resolve true if it had not been used before. */
  useNonce(sessionId: string, nonce: string, ttlMs: number): Promise<boolean>;
}

export interface ShieldServerConfig {
  /** Origins allowed to register with platform "web". Requests without a matching Origin (cURL) are rejected. */
  allowedOrigins?: string[];
  /** Default ["web"]. Origin is only checked for "web"; other platforms must pass verifyAttestation. */
  allowedPlatforms?: string[];
  /** Throw (or reject) to refuse a registration. Required unless allowNoAttestation is set. */
  verifyAttestation?: (body: RegisterRequest, request: ShieldRequest) => void | Promise<void>;
  /** Local development only: registration without a bot check. */
  allowNoAttestation?: boolean;
  sessionTtlMs?: number; // default 12h
  maxClockSkewMs?: number; // default 60s
  maxBodyBytes?: number; // default 10 MiB
  store?: ShieldStore;
  /** Bind each session to the User-Agent it registered with. Default true. */
  bindUserAgent?: boolean;
  /** The path+query the client signed. Default: pathname + search of request.url. */
  canonicalPath?: (request: ShieldRequest) => string;
  onReject?: (code: ShieldErrorCode, request: ShieldRequest, reason: string) => void;
  /** Clock (unix ms), for tests. */
  now?: () => number;
}

export type VerifyResult =
  | {
      ok: true;
      session: StoredSession;
      /** The exact request body bytes (the stream has been read). */
      body: Uint8Array;
      /** Parse a multipart/form-data or urlencoded body (file uploads). */
      formData(): Promise<FormData>;
    }
  | { ok: false; code: ShieldErrorCode; reason: string; response: Response };

export class MemoryShieldStore implements ShieldStore {
  private sessions = new Map<string, StoredSession>();
  private nonces = new Map<string, number>();
  private lastSweep = 0;

  async saveSession(session: StoredSession) {
    this.sessions.set(session.id, session);
  }
  async getSession(id: string) {
    return this.sessions.get(id) ?? null;
  }
  async useNonce(sessionId: string, nonce: string, ttlMs: number) {
    const now = Date.now();
    this.sweep(now);
    const key = `${sessionId}|${nonce}`;
    const exp = this.nonces.get(key);
    if (exp !== undefined && exp > now) return false;
    this.nonces.set(key, now + ttlMs);
    return true;
  }
  private sweep(now: number) {
    if (now - this.lastSweep < 60_000) return;
    this.lastSweep = now;
    for (const [k, exp] of this.nonces) if (exp <= now) this.nonces.delete(k);
    for (const [id, s] of this.sessions) if (s.expiresAt <= now) this.sessions.delete(id);
  }
}

const enc = new TextEncoder();

function b64urlEncode(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64urlDecode(s: string): Uint8Array<ArrayBuffer> | null {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) return null;
  try {
    const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

async function sha256(data: Uint8Array<ArrayBuffer>): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', data));
}

/** Same as the Go verifier: first 8 bytes of SHA-256(User-Agent), hex. */
async function hashUserAgent(ua: string): Promise<string> {
  const h = await sha256(enc.encode(ua));
  return Array.from(h.slice(0, 8), (b) => b.toString(16).padStart(2, '0')).join('');
}

function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers },
  });
}

const STATUS: Record<ShieldErrorCode, number> = {
  missing: 401,
  session: 401,
  skew: 401,
  signature: 401,
  replay: 401,
  body: 413,
  origin: 403,
  attestation: 403,
  bad_request: 400,
};

export class ShieldServer {
  private readonly cfg: Required<Omit<ShieldServerConfig, 'verifyAttestation' | 'onReject'>> &
    Pick<ShieldServerConfig, 'verifyAttestation' | 'onReject'>;
  private readonly keyCache = new Map<string, CryptoKey>();

  constructor(config: ShieldServerConfig) {
    if (!config.verifyAttestation && !config.allowNoAttestation) {
      throw new Error(
        'request-shield: verifyAttestation is required (set allowNoAttestation only for local development)',
      );
    }
    this.cfg = {
      allowedOrigins: config.allowedOrigins ?? [],
      allowedPlatforms: config.allowedPlatforms ?? ['web'],
      verifyAttestation: config.verifyAttestation,
      allowNoAttestation: config.allowNoAttestation ?? false,
      sessionTtlMs: config.sessionTtlMs ?? 12 * 60 * 60 * 1000,
      maxClockSkewMs: config.maxClockSkewMs ?? 60_000,
      maxBodyBytes: config.maxBodyBytes ?? 10 * 1024 * 1024,
      store: config.store ?? new MemoryShieldStore(),
      bindUserAgent: config.bindUserAgent ?? true,
      canonicalPath:
        config.canonicalPath ??
        ((r) => {
          const u = new URL(r.url);
          return u.pathname + u.search;
        }),
      onReject: config.onReject,
      now: config.now ?? Date.now,
    };
  }

  private reject(request: ShieldRequest, code: ShieldErrorCode, reason: string) {
    this.cfg.onReject?.(code, request, reason);
    return {
      ok: false as const,
      code,
      reason,
      response: json(STATUS[code], { error: `shield_${code}` }, { [SHIELD_ERROR_HEADER]: code }),
    };
  }

  /** Handle POST {publicKey, attestation, platform}; returns {sessionId, expiresAt, serverTime}. */
  async register(request: ShieldRequest): Promise<Response> {
    if (request.method.toUpperCase() !== 'POST') {
      return new Response('method not allowed', { status: 405, headers: { Allow: 'POST' } });
    }
    const raw = await request.arrayBuffer();
    if (raw.byteLength > 16 * 1024) return this.reject(request, 'bad_request', 'body too large').response;

    let body: RegisterRequest;
    try {
      body = JSON.parse(new TextDecoder().decode(raw));
    } catch {
      return this.reject(request, 'bad_request', 'invalid JSON').response;
    }
    body.platform ||= 'web';
    if (!this.cfg.allowedPlatforms.includes(body.platform)) {
      return this.reject(request, 'bad_request', `platform "${body.platform}" not allowed`).response;
    }
    if (body.platform === 'web' && this.cfg.allowedOrigins.length > 0) {
      const origin = request.headers.get('origin') ?? '';
      if (!this.cfg.allowedOrigins.includes(origin)) {
        return this.reject(request, 'origin', `origin "${origin}" not allowed`).response;
      }
    }

    const pk = body.publicKey;
    const x = pk && b64urlDecode(pk.x ?? '');
    const y = pk && b64urlDecode(pk.y ?? '');
    if (!pk || pk.kty !== 'EC' || pk.crv !== 'P-256' || x?.length !== 32 || y?.length !== 32) {
      return this.reject(request, 'bad_request', 'publicKey must be an EC P-256 JWK').response;
    }
    const publicKey: PublicKeyJwk = { kty: 'EC', crv: 'P-256', x: pk.x, y: pk.y };
    let key: CryptoKey;
    try {
      key = await importKey(publicKey); // also rejects points that are not on the curve
    } catch {
      return this.reject(request, 'bad_request', 'invalid public key').response;
    }

    if (this.cfg.verifyAttestation) {
      try {
        await this.cfg.verifyAttestation(body, request);
      } catch (e) {
        return this.reject(request, 'attestation', e instanceof Error ? e.message : String(e)).response;
      }
    }

    const now = this.cfg.now();
    const session: StoredSession = {
      id: b64urlEncode(crypto.getRandomValues(new Uint8Array(32))),
      publicKey,
      platform: body.platform,
      expiresAt: now + this.cfg.sessionTtlMs,
    };
    if (this.cfg.bindUserAgent) session.userAgentHash = await hashUserAgent(request.headers.get('user-agent') ?? '');
    await this.cfg.store.saveSession(session, this.cfg.sessionTtlMs);
    this.keyCache.set(session.id, key);

    return json(200, { sessionId: session.id, expiresAt: session.expiresAt, serverTime: now });
  }

  /**
   * Verify a signed request. On success you get the session and the exact body bytes
   * (the request body stream has been read, so use `body` instead of reading it again).
   */
  async verify(request: ShieldRequest): Promise<VerifyResult> {
    if (request.method.toUpperCase() === 'OPTIONS') {
      return this.reject(request, 'missing', 'preflight requests carry no signature');
    }
    const h = (n: string) => request.headers.get(n);
    const sessionId = h(SHIELD_HEADERS.session);
    const tsRaw = h(SHIELD_HEADERS.timestamp);
    const nonce = h(SHIELD_HEADERS.nonce);
    const sigRaw = h(SHIELD_HEADERS.signature);
    if (!sessionId || !tsRaw || !nonce || !sigRaw || nonce.length > 64 || !/^\d{1,16}$/.test(tsRaw)) {
      return this.reject(request, 'missing', 'request is not signed');
    }

    const now = this.cfg.now();
    const skew = now - Number(tsRaw);
    if (Math.abs(skew) > this.cfg.maxClockSkewMs) {
      return this.reject(request, 'skew', `timestamp is ${Math.round(skew / 1000)}s off`);
    }

    const session = await this.cfg.store.getSession(sessionId);
    if (!session || session.expiresAt <= now) {
      return this.reject(request, 'session', 'unknown or expired session');
    }
    if (session.userAgentHash && session.userAgentHash !== (await hashUserAgent(h('user-agent') ?? ''))) {
      return this.reject(request, 'session', 'User-Agent differs from the one that registered');
    }

    const body = new Uint8Array(await request.arrayBuffer());
    if (body.byteLength > this.cfg.maxBodyBytes) return this.reject(request, 'body', 'body too large');

    const sig = b64urlDecode(sigRaw);
    if (!sig || sig.length !== 64) return this.reject(request, 'signature', 'malformed signature');

    let key = this.keyCache.get(session.id);
    if (!key) {
      key = await importKey(session.publicKey);
      this.keyCache.set(session.id, key);
    }
    const canonical = canonicalString(
      request.method,
      this.cfg.canonicalPath(request),
      tsRaw,
      nonce,
      b64urlEncode(await sha256(body)),
    );
    const valid = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sig, enc.encode(canonical));
    if (!valid) return this.reject(request, 'signature', 'signature does not match this request');

    // Only burn the nonce once the signature checks out, so junk can't fill the store.
    if (!(await this.cfg.store.useNonce(session.id, nonce, 2 * this.cfg.maxClockSkewMs))) {
      return this.reject(request, 'replay', 'this exact request was already used');
    }
    const contentType = request.headers.get('content-type') ?? '';
    return { ok: true, session, body, formData: () => parseFormData(body, contentType) };
  }
}

/** Parse multipart/form-data or application/x-www-form-urlencoded bytes into FormData (uses the platform parser). */
export function parseFormData(body: Uint8Array, contentType: string): Promise<FormData> {
  const copy = new Uint8Array(body.byteLength); // real copy (Buffer#slice would not copy)
  copy.set(body);
  return new Response(copy, { headers: { 'content-type': contentType } }).formData();
}

function importKey(jwk: PublicKeyJwk): Promise<CryptoKey> {
  return crypto.subtle.importKey('jwk', { ...jwk, ext: true }, { name: 'ECDSA', namedCurve: 'P-256' }, false, [
    'verify',
  ]);
}

export function createShieldServer(config: ShieldServerConfig): ShieldServer {
  return new ShieldServer(config);
}

/**
 * Cloudflare Turnstile check for registration.
 *   createShieldServer({ verifyAttestation: turnstileVerifier({ secret: env.TURNSTILE_SECRET }) })
 */
export function turnstileVerifier(options: {
  secret: string;
  hostnames?: string[];
  action?: string;
  fetch?: typeof fetch;
}): NonNullable<ShieldServerConfig['verifyAttestation']> {
  const f = options.fetch ?? globalThis.fetch.bind(globalThis);
  return async (body) => {
    if (body.platform !== 'web') throw new Error(`turnstile cannot attest platform "${body.platform}"`);
    if (!body.attestation) throw new Error('missing turnstile token');
    const res = await f('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ secret: options.secret, response: body.attestation }).toString(),
    });
    const out = (await res.json()) as { success: boolean; hostname?: string; action?: string; 'error-codes'?: string[] };
    if (!out.success) throw new Error(`turnstile rejected token: ${out['error-codes']?.join(', ')}`);
    if (options.hostnames?.length && !options.hostnames.includes(out.hostname ?? '')) {
      throw new Error(`turnstile hostname "${out.hostname}" not allowed`);
    }
    if (options.action && out.action !== options.action) throw new Error(`turnstile action "${out.action}" mismatch`);
  };
}

export { corsHeaders, withCors, type CorsOptions, type CorsResult } from './cors.js';
