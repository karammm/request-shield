# request-shield

**[▶ Live demo](https://karammm.github.io/request-shield/)**: send a request, then try to replay, edit or forge it.

Your API only accepts requests that come from **your** Angular or React app. If someone copies the
headers into cURL or Postman, the request is rejected. A spoofed `User-Agent` or `X-Client-Type` makes no difference.

```bash
npm install @request-shield/angular   # Angular
npm install @request-shield/react     # React
npm install @request-shield/core      # anything else (fetch / axios)
npm install @request-shield/server    # Node / Express / Bun / Deno / Workers backend
go get github.com/karammm/request-shield/server/go@latest   # Go backend
```

| Package | What it is |
|---|---|
| `@request-shield/core` | Framework-agnostic client: key management, signing, `fetch` wrapper, axios adapter |
| `@request-shield/angular` | `provideRequestShield()` + `requestShieldInterceptor` for `HttpClient` |
| `@request-shield/react` | `<RequestShieldProvider>`, `useShieldFetch()`, `useShieldClient()` |
| `@request-shield/server` | Verifier for Node 20+, Express, Bun, Deno and Cloudflare Workers |
| `server/go` | Go `net/http` middleware that verifies everything (`github.com/karammm/request-shield/server/go`) |

## Why headers alone can't work

Every header (`User-Agent`, `X-Client-Type`, `Origin`) is plain text that cURL can set to anything.
The check has to depend on a **secret the attacker can't get**. A plain secret embedded in your JS bundle
doesn't count, because anyone can read the bundle.

## How it works

```
Browser (Angular/React)                                Go API
───────────────────────                                ──────
1. crypto.subtle.generateKey(P-256, extractable:false)
   private key never leaves the browser's key store
2. POST /shield/register  { publicKey, turnstileToken } ──►  check Origin allowlist
                                                            verify Turnstile (bot check)
                          ◄── { sessionId, expiresAt }      store sessionId → publicKey
3. Every API call:
   sign( METHOD \n path?query \n timestamp \n nonce \n sha256(body) )
   X-Shield-Session / -Timestamp / -Nonce / -Signature ──►  session exists & not expired?
                                                            same User-Agent as registration?
                                                            timestamp within ±60s?
                                                            signature valid for this session's key?
                                                            nonce never seen before?
```

What an attacker gets when they open DevTools and copy a request into Postman:

| Attack | Result |
|---|---|
| Send the copied request again | ❌ `replay`. Each nonce works once |
| Change the body, path, query or method | ❌ `signature` |
| Send it 2 minutes later | ❌ `skew` |
| Send it from cURL (different User-Agent) | ❌ `session` |
| Make a brand-new request | ❌ Can't sign it. The private key is `extractable: false` and can't be exported |
| Register their own key from a script | ❌ No browser `Origin`, and no valid Turnstile token |

### What it does NOT stop (be honest with yourself)

Nothing running in a browser is 100% unforgeable. The browser belongs to the user, not to you.
- **Headless browsers (Puppeteer/Playwright)** that run your real app can sign requests. Turnstile
  makes this costly but not impossible. Add **rate limiting** per session/user/IP.
- **Someone driving their own logged-in browser** (console, extensions) can call your API through your app.
  That's the same as clicking buttons. Authorization still has to be enforced server-side.
- **This is not authentication.** It proves *which client* sent the request, not *which user*. Keep your
  JWT/session auth for that.
- **Mobile apps:** use Apple **App Attest** / Google **Play Integrity** as the `VerifyAttestation` for
  `platform: "ios" | "android"`. The signing protocol is the same.

## Angular

```ts
// app.config.ts
import { provideHttpClient, withInterceptors } from '@angular/common/http';
import { provideRequestShield, requestShieldInterceptor, createTurnstileTokenProvider } from '@request-shield/angular';

export const appConfig: ApplicationConfig = {
  providers: [
    provideRequestShield({
      apiBase: environment.apiUrl, // only this origin gets signed
      getAttestationToken: createTurnstileTokenProvider({ siteKey: environment.turnstileSiteKey }),
    }),
    provideHttpClient(withInterceptors([requestShieldInterceptor])),
  ],
};
```
Your services keep using `HttpClient` as they do now. Nothing else changes.

## React

```tsx
import { RequestShieldProvider, ShieldClient, useShieldFetch, createTurnstileTokenProvider } from '@request-shield/react';

const shield = new ShieldClient({
  apiBase: import.meta.env.VITE_API_URL,
  getAttestationToken: createTurnstileTokenProvider({ siteKey: import.meta.env.VITE_TURNSTILE_SITE_KEY }),
});

root.render(<RequestShieldProvider client={shield}><App /></RequestShieldProvider>);

function Orders() {
  const fetch = useShieldFetch();          // drop-in signed fetch
  useEffect(() => { fetch(`${API}/api/orders`).then(r => r.json()).then(setOrders); }, [fetch]);
}
```

With **axios** (works in Angular too):
```ts
import axios from 'axios';
import { attachShieldToAxios } from '@request-shield/core';
export const api = axios.create({ baseURL: API });
attachShieldToAxios(api, shield, axios.getAdapter);
```

## Go server

```go
sh, err := shield.New(shield.Config{
    AllowedOrigins:    []string{"https://app.example.com"},
    VerifyAttestation: (&shield.Turnstile{Secret: os.Getenv("TURNSTILE_SECRET")}).Verify,
})
mux.Handle("/shield/register", sh.RegisterHandler())
mux.Handle("/api/", sh.Middleware(apiRouter))
// in handlers: sess, _ := shield.SessionFromContext(r.Context())
```

**CORS:** `shield.CORS` allows the `X-Shield-*` request headers and exposes `X-Shield-Error`, so the
client can recover automatically:
```go
handler := shield.CORS(shield.CORSOptions{AllowedOrigins: origins})(mux)
```

**Multiple server instances:** the default `MemoryStore` is per-process. Use Redis so every instance
shares sessions and used nonces. It's a separate module, so the core stays dependency-free:
```go
// go get github.com/karammm/request-shield/server/go/redisstore@latest
cfg.Store = redisstore.New(redis.NewClient(&redis.Options{Addr: "localhost:6379"}))
```

## Node / Express / Workers server

```ts
import { createShieldServer, turnstileVerifier } from '@request-shield/server';
import { expressShield } from '@request-shield/server/express';

const shield = expressShield(createShieldServer({
  allowedOrigins: ['https://app.example.com'],
  verifyAttestation: turnstileVerifier({ secret: process.env.TURNSTILE_SECRET! }),
}));
app.post('/shield/register', shield.register);
app.use('/api', shield.protect);   // before express.json(); it parses JSON for you
```
On Workers, Bun or Deno, call `shield.register(request)` and `shield.verify(request)` directly. See
[packages/server](packages/server/README.md).

- **CORS:** `app.use(expressCors({ allowedOrigins }))`, or wrap a Fetch handler with `withCors(handler, { allowedOrigins })`.
- **Several instances:** `store: new RedisShieldStore(nodeRedis(client))` (or `ioredis(client)`) from `@request-shield/server/redis`.

## Turnstile (the bot check at registration)

Turnstile is free and usually invisible. It's what stops scripts from registering their own key.
1. Create a widget at Cloudflare → Turnstile and get a **site key** (frontend) and **secret** (backend).
2. Frontend: `getAttestationToken: createTurnstileTokenProvider({ siteKey })`. It loads the script, renders an
   invisible widget and gets a fresh token at each registration. If you use a Content-Security-Policy, allow
   `https://challenges.cloudflare.com` in `script-src` and `frame-src`.
3. Backend: Go `(&shield.Turnstile{Secret: secret}).Verify`, or Node `turnstileVerifier({ secret })`.

`VerifyAttestation` is pluggable, so reCAPTCHA Enterprise, hCaptcha and others work too. `shield.New`
refuses to start without one unless you set `AllowNoAttestation` (local dev only).

## Limitations

- Request bodies must be JSON/text, bytes, `Blob` or `URLSearchParams`. **`FormData` (multipart file
  uploads) can't be signed**, because the browser generates the multipart boundary. Upload via a separate
  endpoint, or send the file as a `Blob`/`ArrayBuffer`.
- Requires a secure context (https, or `localhost` in dev) for WebCrypto.
- If a proxy rewrites paths before the Go server, set `Config.CanonicalPath`.

## Develop

```bash
npm install
npm test          # builds; Go tests (incl. Redis via miniredis); unit tests; shared test vectors
                  # (JS ↔ Node ↔ Go); e2e: real client against the Go server, the Node/Express server,
                  # and Angular HttpClient through the interceptor
cd server/go && SHIELD_DEV=1 go run ./example     # try it locally on :8787
```

## Roadmap

See [ROADMAP.md](ROADMAP.md) and [CHANGELOG.md](CHANGELOG.md).

## Releasing

All npm packages share one version.

1. Bump `version` in `packages/*/package.json` and the `@request-shield/core` dependency range (`^x.y.z`)
   in `angular` and `react`. Run `npm install` to refresh the lockfile.
2. Commit, push, and wait for CI to pass.
3. `git tag vX.Y.Z && git push origin vX.Y.Z`. The **Release (npm)** workflow tests and publishes every
   package with provenance through npm trusted publishing. No npm token is stored in GitHub. It also creates
   the Go module tags `server/go/vX.Y.Z` and `server/go/redisstore/vX.Y.Z`, which Go needs because the
   modules live in subfolders.

A brand-new package's first version must be published by hand (`npm run publish:npm`) before CI can publish it.
After that, add its trusted publisher on npmjs.com.
