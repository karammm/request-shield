# @request-shield/core

Signs your API requests with a **non-exportable WebCrypto key** so they can't be replayed, tampered with,
or forged from cURL/Postman. Framework-agnostic: includes a signed `fetch` and an axios adapter.

**[Live demo](https://karammm.github.io/request-shield/)**: copy a signed request into cURL and watch it get rejected.

```bash
npm install @request-shield/core
```

```ts
import { ShieldClient, createShieldFetch, attachShieldToAxios, createTurnstileTokenProvider } from '@request-shield/core';

const shield = new ShieldClient({
  apiBase: 'https://api.example.com',
  getAttestationToken: createTurnstileTokenProvider({ siteKey: '0x4AAAA…' }), // invisible bot check
});

// fetch
const signedFetch = createShieldFetch(shield);
await signedFetch('https://api.example.com/api/orders');

// or axios
import axios from 'axios';
const api = axios.create({ baseURL: 'https://api.example.com' });
attachShieldToAxios(api, shield, axios.getAdapter);
```

Your server must verify the signatures: [`@request-shield/server`](https://www.npmjs.com/package/@request-shield/server)
for Node/Express/Bun/Deno/Workers, or the Go middleware `go get github.com/karammm/request-shield/server/go@latest`.

Using a framework? See [`@request-shield/angular`](https://www.npmjs.com/package/@request-shield/angular) and
[`@request-shield/react`](https://www.npmjs.com/package/@request-shield/react).

How it works, what it does and doesn't protect against, and server setup: [full documentation](https://github.com/karammm/request-shield#readme).
