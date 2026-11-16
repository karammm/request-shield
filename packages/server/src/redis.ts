/**
 * Redis-backed ShieldStore, so every server instance shares sessions and used nonces.
 *
 *   // node-redis (`redis` package, v4+)
 *   import { createClient } from 'redis';
 *   const redis = await createClient({ url }).connect();
 *   createShieldServer({ store: new RedisShieldStore(nodeRedis(redis)), ... });
 *
 *   // ioredis
 *   import Redis from 'ioredis';
 *   createShieldServer({ store: new RedisShieldStore(ioredis(new Redis(url))), ... });
 */
import type { ShieldStore, StoredSession } from './index.js';

/** The two Redis operations the store needs. Use nodeRedis() / ioredis(), or implement for another client. */
export interface RedisCommands {
  get(key: string): Promise<string | null>;
  /** SET key value PX ttlMs [NX]; resolve true if the value was written. */
  set(key: string, value: string, ttlMs: number, onlyIfAbsent: boolean): Promise<boolean>;
}

/* eslint-disable @typescript-eslint/no-explicit-any */
export function nodeRedis(client: any): RedisCommands {
  return {
    get: (key) => client.get(key),
    set: async (key, value, ttlMs, nx) =>
      (await client.set(key, value, nx ? { PX: ttlMs, NX: true } : { PX: ttlMs })) === 'OK',
  };
}

export function ioredis(client: any): RedisCommands {
  return {
    get: (key) => client.get(key),
    set: async (key, value, ttlMs, nx) =>
      (await (nx ? client.set(key, value, 'PX', ttlMs, 'NX') : client.set(key, value, 'PX', ttlMs))) === 'OK',
  };
}
/* eslint-enable @typescript-eslint/no-explicit-any */

export class RedisShieldStore implements ShieldStore {
  constructor(
    private readonly redis: RedisCommands,
    private readonly prefix = 'shield:',
  ) {}

  async saveSession(session: StoredSession, ttlMs: number): Promise<void> {
    await this.redis.set(`${this.prefix}s:${session.id}`, JSON.stringify(session), Math.max(1, Math.ceil(ttlMs)), false);
  }

  async getSession(id: string): Promise<StoredSession | null> {
    const raw = await this.redis.get(`${this.prefix}s:${id}`);
    return raw ? (JSON.parse(raw) as StoredSession) : null;
  }

  useNonce(sessionId: string, nonce: string, ttlMs: number): Promise<boolean> {
    return this.redis.set(`${this.prefix}n:${sessionId}:${nonce}`, '1', Math.max(1, Math.ceil(ttlMs)), true);
  }
}
