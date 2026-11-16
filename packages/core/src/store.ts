/**
 * Where the signing key + session live on the client.
 *
 * The private key is generated with `extractable: false`, so even code running
 * on the page (devtools, XSS) cannot export the raw key material — it can only
 * ask the browser to sign with it. `CryptoKey` objects survive IndexedDB
 * structured-clone with that property intact.
 */
export interface ShieldSession {
  sessionId: string;
  /** Session expiry, in server time (unix ms). */
  expiresAt: number;
  /** serverTime - clientTime, in ms. Added to Date.now() when signing. */
  clockOffset: number;
  keyPair: CryptoKeyPair;
}

export interface SessionStore {
  load(): Promise<ShieldSession | null>;
  save(session: ShieldSession): Promise<void>;
  clear(): Promise<void>;
}

export class MemorySessionStore implements SessionStore {
  private session: ShieldSession | null = null;
  async load() {
    return this.session;
  }
  async save(session: ShieldSession) {
    this.session = session;
  }
  async clear() {
    this.session = null;
  }
}

const RECORD_KEY = 'current';

/** Persists the session across page reloads. Falls back to "no session" on any IndexedDB error. */
export class IndexedDBSessionStore implements SessionStore {
  private dbPromise: Promise<IDBDatabase> | null = null;

  constructor(
    private readonly dbName = 'request-shield',
    private readonly storeName = 'session',
  ) {}

  private db(): Promise<IDBDatabase> {
    this.dbPromise ??= new Promise((resolve, reject) => {
      const req = indexedDB.open(this.dbName, 1);
      req.onupgradeneeded = () => req.result.createObjectStore(this.storeName);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
    return this.dbPromise;
  }

  private async run<T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest): Promise<T> {
    const db = await this.db();
    return new Promise<T>((resolve, reject) => {
      const req = fn(db.transaction(this.storeName, mode).objectStore(this.storeName));
      req.onsuccess = () => resolve(req.result as T);
      req.onerror = () => reject(req.error);
    });
  }

  async load(): Promise<ShieldSession | null> {
    try {
      return (await this.run<ShieldSession | undefined>('readonly', (s) => s.get(RECORD_KEY))) ?? null;
    } catch {
      return null;
    }
  }

  async save(session: ShieldSession): Promise<void> {
    try {
      await this.run('readwrite', (s) => s.put(session, RECORD_KEY));
    } catch {
      /* private mode etc. — session just won't survive a reload */
    }
  }

  async clear(): Promise<void> {
    try {
      await this.run('readwrite', (s) => s.delete(RECORD_KEY));
    } catch {
      /* ignore */
    }
  }
}

export function defaultSessionStore(): SessionStore {
  return typeof indexedDB !== 'undefined' ? new IndexedDBSessionStore() : new MemorySessionStore();
}
