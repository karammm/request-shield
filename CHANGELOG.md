# Changelog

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
