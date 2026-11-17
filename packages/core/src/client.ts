import { defaultSessionStore, type SessionStore, type ShieldSession } from './store.js';
import { encodeMultipart } from './multipart.js';

export const SHIELD_HEADERS = {
  session: 'X-Shield-Session',
  timestamp: 'X-Shield-Timestamp',
  nonce: 'X-Shield-Nonce',
  signature: 'X-Shield-Signature',
} as const;

/** Response header the server sets on a shield rejection (value = error code). */
export const SHIELD_ERROR_HEADER = 'X-Shield-Error';

/** Error codes after which the client re-registers and retries once. */
const RETRYABLE = new Set(['session', 'skew', 'signature']);

export function isRetryableShieldError(code: string | null | undefined): boolean {
  return !!code && RETRYABLE.has(code);
}

export type SignableBody =
  | string
  | ArrayBuffer
  | ArrayBufferView
  | Blob
  | URLSearchParams
  | FormData
  | null
  | undefined;

export interface ShieldConfig {
  /** Base URL of your API, e.g. "https://api.example.com". Only requests to this origin get signed. */
  apiBase: string;
  /** Registration endpoint, relative to apiBase. Default "/shield/register". */
  registerPath?: string;
  /**
   * Returns a bot-check / attestation token sent at registration
   * (Cloudflare Turnstile, reCAPTCHA Enterprise, App Attest, Play Integrity…).
   * This is what stops a script from registering its own key — strongly recommended.
   */
  getAttestationToken?: () => Promise<string> | string;
  /** Sent at registration; the server decides what each platform must prove. Default "web". */
  platform?: string;
  store?: SessionStore;
  /** fetch used for registration. Default globalThis.fetch. */
  fetch?: typeof fetch;
  /** Override which URLs get signed. Default: same origin as apiBase, excluding the register endpoint. */
  shouldSign?: (url: URL) => boolean;
  /** Re-register this long before the session expires. Default 60s. */
  refreshBeforeExpiryMs?: number;
}

export interface SignedRequest {
  sessionId: string;
  /** Headers to add to the outgoing request. */
  headers: Record<string, string>;
  /** Exactly the bytes that were signed. Send this as the request body. */
  body: string | ArrayBuffer | undefined;
  /** Content-Type implied by the original body (URLSearchParams / Blob / FormData), if any. */
  contentType?: string;
  /**
   * True when `contentType` must replace any Content-Type already on the request.
   * Set for FormData, whose multipart boundary only the signer knows.
   */
  forceContentType?: boolean;
}

export class ShieldError extends Error {
  constructor(
    message: string,
    readonly code: string,
    readonly status?: number,
  ) {
    super(message);
    this.name = 'ShieldError';
  }
}

const enc = new TextEncoder();

export function base64url(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function baseHref(): string | undefined {
  return (globalThis as { location?: { href: string } }).location?.href;
}

export function resolveUrl(url: string | URL): URL {
  return typeof url === 'string' ? new URL(url, baseHref()) : url;
}

/** Build the exact string both sides sign/verify. Must match the server implementation. */
export function canonicalString(
  method: string,
  pathAndQuery: string,
  timestamp: string,
  nonce: string,
  bodyHash: string,
): string {
  return ['RS1', method.toUpperCase(), pathAndQuery, timestamp, nonce, bodyHash].join('\n');
}

interface NormalizedBody {
  bytes: Uint8Array<ArrayBuffer>;
  body: string | ArrayBuffer | undefined;
  contentType?: string;
  forceContentType?: boolean;
}

async function normalizeBody(body: SignableBody): Promise<NormalizedBody> {
  if (body == null) return { bytes: new Uint8Array(0), body: undefined };
  if (typeof body === 'string') return { bytes: enc.encode(body), body };
  if (body instanceof URLSearchParams) {
    const s = body.toString();
    return { bytes: enc.encode(s), body: s, contentType: 'application/x-www-form-urlencoded;charset=UTF-8' };
  }
  if (body instanceof ArrayBuffer) return { bytes: new Uint8Array(body), body };
  if (ArrayBuffer.isView(body)) {
    const copy = new Uint8Array(body.byteLength);
    copy.set(new Uint8Array(body.buffer, body.byteOffset, body.byteLength));
    return { bytes: copy, body: copy.buffer };
  }
  if (typeof FormData !== 'undefined' && body instanceof FormData) {
    const { body: bytes, contentType } = await encodeMultipart(body);
    return { bytes, body: bytes.buffer, contentType, forceContentType: true };
  }
  if (typeof Blob !== 'undefined' && body instanceof Blob) {
    const buf = await body.arrayBuffer();
    return { bytes: new Uint8Array(buf), body: buf, contentType: body.type || undefined };
  }
  throw new ShieldError(
    'request-shield: unsupported body type (streams cannot be signed; send JSON, text, bytes, a Blob or FormData)',
    'unsupported_body',
  );
}

export class ShieldClient {
  readonly apiOrigin: string;
  private readonly registerUrl: URL;
  private readonly store: SessionStore;
  private readonly fetchImpl: typeof fetch;
  private session: ShieldSession | null = null;
  private loading: Promise<void> | null = null;
  private registering: Promise<ShieldSession> | null = null;

  constructor(private readonly config: ShieldConfig) {
    if (!globalThis.crypto?.subtle) {
      throw new ShieldError(
        'request-shield: WebCrypto unavailable (page must be served over https or localhost)',
        'no_webcrypto',
      );
    }
    const base = resolveUrl(config.apiBase);
    this.apiOrigin = base.origin;
    this.registerUrl = new URL(config.registerPath ?? '/shield/register', base);
    this.store = config.store ?? defaultSessionStore();
    this.fetchImpl = config.fetch ?? globalThis.fetch.bind(globalThis);
  }

  /** Should this URL be signed? Never true for third-party origins, so keys/sessions don't leak. */
  shouldSign(url: string | URL): boolean {
    const u = resolveUrl(url);
    if (this.config.shouldSign) return this.config.shouldSign(u);
    return u.origin === this.apiOrigin && u.pathname !== this.registerUrl.pathname;
  }

  /** Returns a valid session, registering a fresh key pair if needed. Concurrent callers share one registration. */
  async getSession(): Promise<ShieldSession> {
    this.loading ??= this.store
      .load()
      .then((s) => {
        this.session ??= s;
      })
      .catch(() => {});
    await this.loading;

    const s = this.session;
    const margin = this.config.refreshBeforeExpiryMs ?? 60_000;
    if (s && s.expiresAt - margin > Date.now() + s.clockOffset) return s;

    this.registering ??= this.register().finally(() => {
      this.registering = null;
    });
    return this.registering;
  }

  /** Drop the session if it is still the one that the server rejected. */
  async invalidate(sessionId: string): Promise<void> {
    if (this.session?.sessionId !== sessionId) return;
    this.session = null;
    await this.store.clear().catch(() => {});
  }

  /** Forget the current session entirely (e.g. on logout). */
  async reset(): Promise<void> {
    this.session = null;
    await this.store.clear().catch(() => {});
  }

  private async register(): Promise<ShieldSession> {
    const keyPair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, [
      'sign',
      'verify',
    ]);
    const jwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
    const attestation = this.config.getAttestationToken ? await this.config.getAttestationToken() : undefined;

    const res = await this.fetchImpl(this.registerUrl.href, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        publicKey: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y },
        attestation,
        platform: this.config.platform ?? 'web',
      }),
    });
    if (!res.ok) {
      throw new ShieldError(`request-shield: registration failed (${res.status})`, 'register_failed', res.status);
    }
    const data = (await res.json()) as { sessionId: string; expiresAt: number; serverTime: number };
    const session: ShieldSession = {
      sessionId: data.sessionId,
      expiresAt: data.expiresAt,
      clockOffset: data.serverTime - Date.now(),
      keyPair,
    };
    this.session = session;
    await this.store.save(session).catch(() => {});
    return session;
  }

  /**
   * Sign a request. Send the returned `body` (not your original one) so the bytes on the wire
   * are exactly the bytes that were hashed.
   */
  async signRequest(method: string, url: string | URL, body?: SignableBody): Promise<SignedRequest> {
    const u = resolveUrl(url);
    const normalized = await normalizeBody(body);
    const session = await this.getSession();

    const timestamp = String(Date.now() + session.clockOffset);
    const nonce = base64url(crypto.getRandomValues(new Uint8Array(16)));
    const bodyHash = base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', normalized.bytes)));
    const canonical = canonicalString(method, u.pathname + u.search, timestamp, nonce, bodyHash);
    const signature = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      session.keyPair.privateKey,
      enc.encode(canonical),
    );

    return {
      sessionId: session.sessionId,
      headers: {
        [SHIELD_HEADERS.session]: session.sessionId,
        [SHIELD_HEADERS.timestamp]: timestamp,
        [SHIELD_HEADERS.nonce]: nonce,
        [SHIELD_HEADERS.signature]: base64url(new Uint8Array(signature)),
      },
      body: normalized.body,
      contentType: normalized.contentType,
      forceContentType: normalized.forceContentType,
    };
  }
}
