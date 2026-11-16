# Roadmap

## 0.2.0: Node backends, live demo, production helpers

Goal: make request-shield usable for teams whose backend isn't Go, and let people see it work in 30 seconds.

| | Item | Why |
|---|---|---|
| ✅ | **`@request-shield/server`**: verifier for Node 20+, Express, Bun, Deno, Cloudflare Workers | Most Angular/React teams run Node backends; until now only Go was supported |
| ✅ | **Express adapter** (`@request-shield/server/express`): `register` + `protect`, parses JSON, exposes `req.rawBody` / `req.shieldSession` | Drop-in for the most common Node framework |
| ✅ | **`turnstileVerifier()`** for Node | Same bot check the Go side has |
| ✅ | **Live demo** on GitHub Pages: send a request, then replay / edit / forge it as an attacker | Shows the value instantly; linked from README and npm |
| ✅ | Clearer npm descriptions, demo links on every package page | Discoverability |
| ✅ | **Turnstile client helper**: `createTurnstileTokenProvider({ siteKey })` for `getAttestationToken` | Today every user writes this glue themselves |
| ✅ | **Redis stores**: `RedisShieldStore` (Node) and `redisstore` (Go) | Needed as soon as an API runs more than one instance |
| ✅ | **CORS helper** in both servers (allow `X-Shield-*`, expose `X-Shield-Error`) | Most common setup mistake |
| ✅ | Cross-language test: JS client ↔ Node server ↔ Go server share a test vector for the canonical string | Guards against the two verifiers drifting |

Release checklist: bump all 4 packages to 0.2.0 (and `^0.2.0` core ranges) → CI green →
`@request-shield/server` is new, so **publish it once by hand** (`npm run publish:npm` in Terminal) and add its
trusted publisher → re-check the other 3 trusted publishers (they expire after 2 unused days) → push tag `v0.2.0`.

## Later (0.3+)

- **Mobile attestation**: verifiers for Apple App Attest and Google Play Integrity, plus a React Native / Flutter signing client.
- **Key rotation**: rotate the session key without a full re-registration.
- **FormData / file uploads**: sign multipart bodies (hash per part, or a separate signed upload URL flow).
- **Framework adapters**: Fastify, Hono, NestJS guard; Go: chi / gin / echo examples.
- **Observability**: rejection metrics (OpenTelemetry), a dashboard recipe for spotting replay attempts.
- **Proof-of-work fallback** for sites that can't use Turnstile.
