import { HttpErrorResponse, type HttpInterceptorFn } from '@angular/common/http';
import { InjectionToken, inject, makeEnvironmentProviders, type EnvironmentProviders } from '@angular/core';
import { catchError, defer, switchMap, throwError, type Observable } from 'rxjs';
import {
  isRetryableShieldError,
  resolveUrl,
  SHIELD_ERROR_HEADER,
  ShieldClient,
  type ShieldConfig,
  type SignableBody,
} from '@request-shield/core';

export * from '@request-shield/core';

export const REQUEST_SHIELD = new InjectionToken<ShieldClient>('REQUEST_SHIELD');

/**
 * app.config.ts:
 *   providers: [
 *     provideRequestShield({ apiBase: environment.apiUrl, getAttestationToken: () => turnstile.token() }),
 *     provideHttpClient(withInterceptors([requestShieldInterceptor])),
 *   ]
 */
export function provideRequestShield(config: ShieldConfig | ShieldClient): EnvironmentProviders {
  const client = config instanceof ShieldClient ? config : new ShieldClient(config);
  return makeEnvironmentProviders([{ provide: REQUEST_SHIELD, useValue: client }]);
}

export const requestShieldInterceptor: HttpInterceptorFn = (req, next) => {
  const client = inject(REQUEST_SHIELD);
  const url = resolveUrl(req.urlWithParams);
  if (!client.shouldSign(url)) return next(req);

  // Serialize exactly as Angular would, then send that serialized form so the
  // signed bytes and the wire bytes are identical. Keep Angular's content-type.
  const serialized = req.serializeBody() as SignableBody;
  const contentType = req.headers.get('Content-Type') ?? req.detectContentTypeHeader();

  const send = (isRetry: boolean): Observable<any> =>
    defer(() => client.signRequest(req.method, url, serialized)).pipe(
      switchMap((signed) => {
        const setHeaders: Record<string, string> = { ...signed.headers };
        // FormData: only the signer knows the multipart boundary, so its Content-Type always wins.
        const ct = signed.forceContentType ? signed.contentType : (contentType ?? signed.contentType);
        if (ct && signed.body !== undefined) setHeaders['Content-Type'] = ct;
        return next(req.clone({ setHeaders, body: signed.body ?? null })).pipe(
          catchError((err: unknown) => {
            if (
              !isRetry &&
              err instanceof HttpErrorResponse &&
              err.status === 401 &&
              isRetryableShieldError(err.headers.get(SHIELD_ERROR_HEADER))
            ) {
              return defer(() => client.invalidate(signed.sessionId)).pipe(switchMap(() => send(true)));
            }
            return throwError(() => err);
          }),
        );
      }),
    );

  return send(false);
};
