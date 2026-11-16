# @request-shield/server

Server-side verifier for [request-shield](https://github.com/karammm/request-shield). Rejects API requests that are
replayed, edited, sent late or not signed by your real app. It's built on Web standards (WebCrypto and the Fetch API),
so it runs on **Node 20+, Express, Bun, Deno and Cloudflare Workers**.

**[Live demo](https://karammm.github.io/request-shield/)**

```bash
npm install @request-shield/server
```

### Express

```ts
import express from 'express';
import { createShieldServer, turnstileVerifier } from '@request-shield/server';
import { expressShield } from '@request-shield/server/express';

const shield = expressShield(createShieldServer({
  allowedOrigins: ['https://app.example.com'],
  verifyAttestation: turnstileVerifier({ secret: process.env.TURNSTILE_SECRET! }),
}));

app.post('/shield/register', shield.register);
app.use('/api', shield.protect); // mount before express.json(); it parses JSON for you
app.post('/api/orders', (req, res) => { req.body; req.rawBody; req.shieldSession; });
```

### Cloudflare Workers / Bun / Deno (Fetch API)

```ts
const shield = createShieldServer({ allowedOrigins: [...], verifyAttestation: turnstileVerifier({ secret }) });

export default {
  async fetch(request: Request) {
    if (new URL(request.url).pathname === '/shield/register') return shield.register(request);
    const v = await shield.verify(request);
    if (!v.ok) return v.response;           // 401 with X-Shield-Error: replay | signature | skew | …
    const body = v.body;                    // exact request bytes (the stream has been read)
    // ...your handler
  },
};
```

**CORS:** `app.use(expressCors({ allowedOrigins }))`, or wrap a Fetch handler: `withCors(handler, { allowedOrigins })`.
The `X-Shield-*` headers are allowed and `X-Shield-Error` is exposed for you.

**More than one instance:** share sessions and nonces through Redis:
```ts
import { RedisShieldStore, nodeRedis, ioredis } from '@request-shield/server/redis';
createShieldServer({ store: new RedisShieldStore(nodeRedis(redisClient)), ... }); // or ioredis(client)
```
The client side is [`@request-shield/angular`](https://www.npmjs.com/package/@request-shield/angular),
[`@request-shield/react`](https://www.npmjs.com/package/@request-shield/react) or
[`@request-shield/core`](https://www.npmjs.com/package/@request-shield/core).
[Full documentation](https://github.com/karammm/request-shield#readme).
