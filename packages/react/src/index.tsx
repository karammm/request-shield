import { createContext, useContext, useMemo, type ReactNode } from 'react';
import { createShieldFetch, ShieldClient, type ShieldConfig } from '@request-shield/core';

export * from '@request-shield/core';

const ShieldContext = createContext<ShieldClient | null>(null);

type ProviderProps = { children: ReactNode } & ({ client: ShieldClient } | { config: ShieldConfig });

/**
 * Create the client once (module scope is best) and pass it in:
 *
 *   const shield = new ShieldClient({ apiBase: import.meta.env.VITE_API_URL, getAttestationToken });
 *   <RequestShieldProvider client={shield}><App /></RequestShieldProvider>
 */
export function RequestShieldProvider(props: ProviderProps) {
  const cfg = 'config' in props ? props.config : null;
  const client = useMemo(
    () => ('client' in props ? props.client : new ShieldClient(cfg!)),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    ['client' in props ? props.client : cfg],
  );
  return <ShieldContext.Provider value={client}>{props.children}</ShieldContext.Provider>;
}

export function useShieldClient(): ShieldClient {
  const client = useContext(ShieldContext);
  if (!client) throw new Error('useShieldClient must be used inside <RequestShieldProvider>');
  return client;
}

/** A signed drop-in replacement for `fetch`. Stable across renders. */
export function useShieldFetch(): typeof fetch {
  const client = useShieldClient();
  return useMemo(() => createShieldFetch(client), [client]);
}
