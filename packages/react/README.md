# @request-shield/react

React provider and hooks for [request-shield](https://github.com/karammm/request-shield): every request to your API is signed with a
non-exportable WebCrypto key, so copying it into cURL/Postman doesn't work.

**[Live demo](https://karammm.github.io/request-shield/)**: copy a signed request into cURL and watch it get rejected.

```bash
npm install @request-shield/react
```

```tsx
import { RequestShieldProvider, ShieldClient, useShieldFetch, createTurnstileTokenProvider } from '@request-shield/react';

const shield = new ShieldClient({
  apiBase: import.meta.env.VITE_API_URL,
  getAttestationToken: createTurnstileTokenProvider({ siteKey: TURNSTILE_SITE_KEY }),
});

root.render(<RequestShieldProvider client={shield}><App /></RequestShieldProvider>);

function Orders() {
  const fetch = useShieldFetch(); // drop-in signed fetch
  // ...
}
```

Using axios? `attachShieldToAxios(api, shield, axios.getAdapter)` (re-exported from this package).
Your server must verify the signatures: [`@request-shield/server`](https://www.npmjs.com/package/@request-shield/server) (Node) or `go get github.com/karammm/request-shield/server/go@latest` (Go).
[Full documentation](https://github.com/karammm/request-shield#readme).
