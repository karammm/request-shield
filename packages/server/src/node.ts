/** Helpers shared by the Node-based adapters (Express, Fastify, NestJS). Internal. */
import type { ShieldRequest } from './index.js';

/* eslint-disable @typescript-eslint/no-explicit-any */

/** Read a Node request stream into bytes, stopping once `limit` is exceeded. */
export async function readStream(stream: AsyncIterable<Uint8Array>, limit: number): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of stream) {
    size += chunk.length;
    if (size > limit) break;
    chunks.push(chunk);
  }
  const out = new Uint8Array(size > limit ? limit + 1 : size);
  let offset = 0;
  for (const c of chunks) {
    out.set(c.subarray(0, out.length - offset), offset);
    offset += c.length;
    if (offset >= out.length) break;
  }
  return out;
}

export function toShieldRequest(
  method: string,
  pathWithQuery: string,
  nodeHeaders: Record<string, string | string[] | undefined>,
  body: Uint8Array,
): ShieldRequest {
  const headers = new Headers();
  for (const [k, v] of Object.entries(nodeHeaders)) {
    if (v !== undefined) headers.set(k, Array.isArray(v) ? v.join(', ') : v);
  }
  return {
    method,
    url: `http://${headers.get('host') ?? 'localhost'}${pathWithQuery}`,
    headers,
    // Copy into a fresh ArrayBuffer. Node Buffers are often views into a shared memory pool, and
    // Buffer#slice does NOT copy, so `.slice().buffer` would expose the whole pool.
    arrayBuffer: async () => copyToArrayBuffer(body),
  };
}

export function copyToArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const out = new Uint8Array(bytes.byteLength);
  out.set(bytes);
  return out.buffer;
}

export function isFormContentType(contentType: string): boolean {
  return /^multipart\/form-data|^application\/x-www-form-urlencoded/i.test(contentType);
}

/** Split FormData into plain fields and web File objects; repeated names become arrays. */
export function splitForm(form: FormData): { fields: Record<string, string | string[]>; files: Record<string, File | File[]> } {
  const fields: Record<string, string | string[]> = {};
  const files: Record<string, File | File[]> = {};
  for (const [name, value] of form.entries()) {
    const bucket: Record<string, unknown> = typeof value === 'string' ? fields : files;
    const prev = bucket[name];
    bucket[name] = prev === undefined ? value : Array.isArray(prev) ? [...prev, value] : [prev, value];
  }
  return { fields, files };
}

/**
 * Decode a verified body the way handlers expect: JSON → object, forms/uploads → fields + files, else text.
 * Returns undefined body for an empty request.
 */
export async function decodeBody(
  bytes: Uint8Array,
  contentType: string,
  formData: () => Promise<FormData>,
): Promise<{ body: unknown; files?: Record<string, File | File[]> }> {
  if (!bytes.length) return { body: undefined };
  if (isFormContentType(contentType)) {
    const { fields, files } = splitForm(await formData());
    return { body: fields, files };
  }
  const text = new TextDecoder().decode(bytes);
  if (/json/i.test(contentType)) return { body: JSON.parse(text) };
  return { body: text };
}

export function toNodeBuffer(bytes: Uint8Array): Uint8Array {
  const B = (globalThis as any).Buffer;
  return B ? B.from(bytes) : bytes;
}
