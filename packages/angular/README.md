# @request-shield/angular

Angular `HttpClient` interceptor for [request-shield](https://github.com/karammm/request-shield): every request to your API is signed with a
non-exportable WebCrypto key, so copying it into cURL/Postman doesn't work.

**[Live demo](https://karammm.github.io/request-shield/)**: copy a signed request into cURL and watch it get rejected.

```bash
npm install @request-shield/angular
```

```ts
// app.config.ts
import { provideHttpClient, withInterceptors } from '@angular/common/http';
import { provideRequestShield, requestShieldInterceptor } from '@request-shield/angular';

export const appConfig: ApplicationConfig = {
  providers: [
    provideRequestShield({
      apiBase: environment.apiUrl,
      getAttestationToken: () => getTurnstileToken(),
    }),
    provideHttpClient(withInterceptors([requestShieldInterceptor])),
  ],
};
```

Your services keep using `HttpClient` unchanged. Requires Angular 16+.
Your server must verify the signatures: `go get github.com/karammm/request-shield/server/go`.
[Full documentation](https://github.com/karammm/request-shield#readme).
