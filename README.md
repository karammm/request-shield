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
| `@request-shield/server` | Verifier for Node 20+: Express, Fastify, Hono, NestJS, Bun, Deno and Cloudflare Workers |
| `server/go` | Go `net/http` middleware (works with chi, echo, gin; see [examples](server/go/examples)), plus `shieldtest` for tests |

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
| Register their own key from a script | ❌ No valid Turnstile token (see below) |

### "But Postman can fake the `Origin` and `User-Agent` headers"

Yes, and that's why the `Origin` check alone is **not** what protects registration. Tested against the Go server:

| Server setup | Postman with forged browser `Origin` + `User-Agent` |
|---|---|
| Origin check only (`AllowNoAttestation`, dev mode) | ⚠️ **gets in**: registers its own key, then signs its own requests |
| Origin check **+ Turnstile** (production) | ❌ `403 attestation`: forged headers don't produce a Turnstile token |

A Turnstile token is only issued to a real browser that passes Cloudflare's check on your site. Each token works
once and expires within minutes. So **always run production with a bot check**. `shield.New` / `createShieldServer`
refuse to start without one unless you explicitly opt out for local development.

### What it does NOT stop (be honest with yourself)

Nothing running in a browser is 100% unforgeable. The browser belongs to the user, not to you.
- **A person who solves Turnstile by hand** in their own browser, copies the fresh token from DevTools and pastes
  it into a registration request within minutes, gets a session for their own key. That is manual, slow work.
  Keep `SessionTTL` short so such a session dies quickly (your app re-registers automatically), and rate-limit
  `/shield/register` and each session.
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

**Other frameworks:**

| Framework | Import | Usage |
|---|---|---|
| Fastify | `@request-shield/server/fastify` | `api.register(shield.protect)` inside the protected scope; `app.post('/shield/register', shield.register)` |
| Hono | `@request-shield/server/hono` | `app.use('/api/*', shield.protect)`; `c.req.json()` still works; `c.get('shieldSession')` |
| NestJS | `@request-shield/server/nestjs` | `NestFactory.create(AppModule, { rawBody: true })`, then `app.useGlobalGuards(new ShieldGuard(server))` or `@UseGuards(...)` |
| Workers / Bun / Deno | `@request-shield/server` | `shield.register(request)`, `shield.verify(request)` |

- **CORS:** `expressCors`, `fastifyCors`, `honoCors`, or wrap a Fetch handler with `withCors(handler, { allowedOrigins })`.
- **Several instances:** `store: new RedisShieldStore(nodeRedis(client))` (or `ioredis(client)`) from `@request-shield/server/redis`.

## File uploads

`FormData` is signed like any other body, file contents included. The client encodes the multipart body itself
(byte-for-byte the format browsers use), so it knows the exact bytes before sending:

```ts
const form = new FormData();
form.append('caption', 'Holiday');
form.append('photo', fileInput.files[0]);
http.post('/api/upload', form);                       // Angular HttpClient: no changes needed
signedFetch('/api/upload', { method: 'POST', body: form });  // fetch / React
```

On the server, uploads arrive as usual: Go `r.FormFile(...)`; Express/Fastify `req.files.photo`; NestJS
`req.files`; Hono `c.req.parseBody()`; Workers `await result.formData()`. Swapping a file after signing is rejected.
The whole upload is held in memory to hash it, and the default limit is 10 MB (`MaxBodyBytes` / `maxBodyBytes`).
For very large files, upload directly to object storage with a pre-signed URL obtained through a shielded request.

## Testing your API from Go

`shieldtest` registers and signs exactly like the browser client:
```go
c := shieldtest.MustRegister(t, srv.URL, shieldtest.WithOrigin("https://app.example.com"))
res, err := c.Post("/api/orders", "application/json", strings.NewReader(`{"id":1}`))
```
From Node, `new ShieldClient({ apiBase })` works in tests as-is (Node has WebCrypto).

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

- Streaming request bodies (`ReadableStream`) can't be signed; the body must be known up front. JSON, text,
  bytes, `Blob`, `URLSearchParams` and `FormData` all work.
- Uploads are buffered in memory for hashing (default limit 10 MB).
- Requires a secure context (https, or `localhost` in dev) for WebCrypto.
- If a proxy rewrites paths before the Go server, set `Config.CanonicalPath`.

## Develop

```bash
npm install
npm test          # builds; Go tests (incl. Redis via miniredis); unit tests; shared test vectors
                  # (JS ↔ Node ↔ Go); e2e: real client against the Go server, Express, Fastify, Hono,
                  # NestJS, Angular HttpClient; Go chi/echo/gin examples
cd server/go && SHIELD_DEV=1 go run ./example     # try it locally on :8787
```

## Roadmap

See [ROADMAP.md](ROADMAP.md) and [CHANGELOG.md](CHANGELOG.md).

## Releasing

All npm packages share one version.

1. Bump `version` in `packages/*/package.json` and the `@request-shield/core` dependency range (`^x.y.z`)
   in `server`, `angular` and `react`. Run `npm install` to refresh the lockfile.
2. Commit, push, and wait for CI to pass.
3. `git tag vX.Y.Z && git push origin vX.Y.Z`. The **Release (npm)** workflow tests and publishes every
   package with provenance through npm trusted publishing. No npm token is stored in GitHub. It also creates
   the Go module tags `server/go/vX.Y.Z` and `server/go/redisstore/vX.Y.Z`, which Go needs because the
   modules live in subfolders.

A brand-new package's first version must be published by hand (`npm run publish:npm`) before CI can publish it.
After that, add its trusted publisher on npmjs.com.
