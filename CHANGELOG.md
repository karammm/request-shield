# Changelog

## 0.3.1

Package metadata only, no code changes.
- npm descriptions and keywords now cover what 0.3.0 added: Fastify, Hono and NestJS adapters, and signed file uploads.

## 0.3.0

**File uploads**
- `FormData` bodies are now signed, file contents included. The client encodes multipart itself, byte-for-byte like browsers (verified against the platform's own encoder), and sets the matching `Content-Type`, even if the caller set a wrong one. Works with fetch, axios and Angular `HttpClient` unchanged.
- Server: `verify()` results have `formData()`. Express, Fastify and NestJS put fields in `req.body` and files in `req.files` (web `File` objects). Go's `r.FormFile` works as before.
- New `encodeMultipart()` and `parseFormData()` helpers.

**Frameworks**
- `@request-shield/server/fastify`: `fastifyShield()` (`register`, scoped `protect` plugin) and `fastifyCors()`.
- `@request-shield/server/hono`: `honoShield()` and `honoCors()`; body reading in handlers still works.
- `@request-shield/server/nestjs`: `ShieldGuard` (global or per controller, with `exclude`), for Express and Fastify platforms.
- Go: tested examples for **chi**, **echo v5** and **gin** (`server/go/examples`, a separate module).
- Go: new `shieldtest` package to register and send signed requests from Go tests.

**Fixes**
- Express adapter: bodies that arrive as a Node `Buffer` (`express.raw()`, `express.json({ verify })`, NestJS `rawBody`) failed verification, because `Buffer#slice()` doesn't copy and the whole shared memory pool was hashed. The adapter now copies exactly the body bytes. If you used one of those setups with 0.2.0, upgrade.

**Docs**
- README explains why forged `Origin`/`User-Agent` headers (e.g. from Postman) are stopped by the bot check, not by the Origin check, with test results, and the remaining manual-token risk.

## 0.2.0

**New: `@request-shield/server`**: verify signatures on Node 20+, Express, Bun, Deno and Cloudflare Workers.
- `createShieldServer()` with `register(request)` / `verify(request)` on standard Fetch `Request`s.
- `@request-shield/server/express`: `expressShield()` (`register`, `protect`; parses JSON, sets `req.rawBody` and `req.shieldSession`) and `expressCors()`.
- `@request-shield/server/redis`: `RedisShieldStore` with `nodeRedis()` / `ioredis()` adapters, so several instances can share sessions and nonces.
- `turnstileVerifier()`, `corsHeaders()`, `withCors()`.

**Client (`core`, re-exported by `angular` / `react`)**
- `createTurnstileTokenProvider({ siteKey })`: a ready-made `getAttestationToken` that loads Turnstile, renders one invisible widget and gets a fresh token per registration.

**Go**
- `shield.CORS(...)`: CORS middleware with the shield headers allowed and `X-Shield-Error` exposed.
- New module `github.com/karammm/request-shield/server/go/redisstore` (needs Go 1.26+; the core module stays dependency-free on Go 1.25+).
- Go module versions now resolve: `go get github.com/karammm/request-shield/server/go@v0.2.0`. Releases tag `server/go/vX.Y.Z` automatically.

**Project**
- Live demo: https://karammm.github.io/request-shield/
- Shared test vectors (`testdata/vectors.json`) keep the JS client, Node verifier and Go verifier in agreement.

## 0.1.0

First release: `@request-shield/core`, `@request-shield/angular`, `@request-shield/react` and the Go middleware.
