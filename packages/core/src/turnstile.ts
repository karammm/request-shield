/**
 * Cloudflare Turnstile helper for `getAttestationToken`.
 *
 *   new ShieldClient({
 *     apiBase: 'https://api.example.com',
 *     getAttestationToken: createTurnstileTokenProvider({ siteKey: '0x4AAAAAAA...' }),
 *   });
 *
 * Loads the Turnstile script once, renders one invisible widget, and returns a fresh token per call
 * (tokens are single-use). Visitors only see a challenge if Cloudflare decides it needs interaction.
 */

interface TurnstileApi {
  render(container: HTMLElement | string, params: Record<string, unknown>): string | undefined;
  execute(widget: string | HTMLElement): void;
  reset(widget: string | HTMLElement): void;
}

export interface TurnstileOptions {
  /** Your Turnstile site key (public). */
  siteKey: string;
  /** Optional action name; verify it server-side with `action`. */
  action?: string;
  /** Element (or CSS selector) to render into. Default: a small fixed container at the bottom-right. */
  container?: HTMLElement | string;
  /** Default "interaction-only": invisible unless a challenge is needed. */
  appearance?: 'always' | 'execute' | 'interaction-only';
  /** Reject if no token arrives in time. Default 30s. */
  timeoutMs?: number;
  scriptUrl?: string;
}

const SCRIPT_URL = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
let scriptPromise: Promise<TurnstileApi> | null = null;

function turnstileGlobal(): TurnstileApi | undefined {
  return (globalThis as { turnstile?: TurnstileApi }).turnstile;
}

function loadTurnstile(url: string): Promise<TurnstileApi> {
  const existing = turnstileGlobal();
  if (existing) return Promise.resolve(existing);
  scriptPromise ??= new Promise<TurnstileApi>((resolve, reject) => {
    const s = document.createElement('script');
    s.src = url;
    s.async = true;
    s.onload = () => {
      const t = turnstileGlobal();
      if (t) resolve(t);
      else reject(new Error('request-shield: Turnstile script loaded but window.turnstile is missing'));
    };
    s.onerror = () => {
      scriptPromise = null;
      reject(new Error('request-shield: failed to load the Turnstile script (blocked by CSP or an ad blocker?)'));
    };
    document.head.appendChild(s);
  });
  return scriptPromise;
}

export function createTurnstileTokenProvider(options: TurnstileOptions): () => Promise<string> {
  let widgetId: string | undefined;
  let container: HTMLElement | string | undefined;
  let pending: { resolve: (t: string) => void; reject: (e: Error) => void } | null = null;
  let queue: Promise<unknown> = Promise.resolve();

  const settle = (fn: (p: NonNullable<typeof pending>) => void) => {
    const p = pending;
    pending = null;
    if (p) fn(p);
  };

  const getContainer = (): HTMLElement | string => {
    if (options.container) return options.container;
    const el = document.createElement('div');
    el.setAttribute('data-request-shield-turnstile', '');
    el.style.cssText = 'position:fixed;right:16px;bottom:16px;z-index:2147483647';
    document.body.appendChild(el);
    return el;
  };

  const getToken = async (): Promise<string> => {
    const turnstile = await loadTurnstile(options.scriptUrl ?? SCRIPT_URL);
    const token = new Promise<string>((resolve, reject) => {
      pending = { resolve, reject };
    });
    if (widgetId === undefined) {
      container = getContainer();
      widgetId = turnstile.render(container, {
        sitekey: options.siteKey,
        action: options.action,
        appearance: options.appearance ?? 'interaction-only',
        execution: 'execute',
        callback: (t: string) => settle((p) => p.resolve(t)),
        'error-callback': (code?: string) => {
          settle((p) => p.reject(new Error(`request-shield: Turnstile error ${code ?? ''}`.trim())));
          return true; // we handle it; suppress Turnstile's console error
        },
        'expired-callback': () => {},
      });
    } else {
      turnstile.reset(widgetId);
    }
    turnstile.execute(widgetId ?? container!);

    const timeoutMs = options.timeoutMs ?? 30_000;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        settle(() => {});
        reject(new Error('request-shield: Turnstile timed out'));
      }, timeoutMs);
    });
    try {
      return await Promise.race([token, timeout]);
    } finally {
      clearTimeout(timer);
    }
  };

  // One widget, so serialize concurrent callers.
  return () => {
    const next = queue.then(getToken, getToken);
    queue = next.catch(() => {});
    return next;
  };
}
