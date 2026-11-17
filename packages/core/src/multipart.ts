/**
 * Encode FormData as multipart/form-data ourselves, so we know the exact bytes (including the boundary)
 * before sending. The signature then covers the whole upload, file contents included.
 * Follows the HTML spec's multipart/form-data encoding (the same format browsers produce).
 */

const enc = new TextEncoder();

function randomBoundary(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return '----RequestShield' + Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** Field names and filenames: escape ", CR and LF as the HTML spec requires. */
function escapeName(s: string): string {
  return s.replace(/"/g, '%22').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

/** String values: normalize every line break to CRLF, as browsers do. */
function normalizeNewlines(s: string): string {
  return s.replace(/\r\n|\r|\n/g, '\r\n');
}

export interface EncodedMultipart {
  body: Uint8Array<ArrayBuffer>;
  contentType: string;
}

export async function encodeMultipart(form: FormData, boundary = randomBoundary()): Promise<EncodedMultipart> {
  const chunks: Uint8Array[] = [];
  for (const [name, value] of form.entries()) {
    // Spec: line breaks in field names become CRLF first, then CR/LF/quote are percent-escaped.
    let head = `--${boundary}\r\nContent-Disposition: form-data; name="${escapeName(normalizeNewlines(name))}"`;
    if (typeof value === 'string') {
      chunks.push(enc.encode(`${head}\r\n\r\n`), enc.encode(normalizeNewlines(value)), enc.encode('\r\n'));
    } else {
      const file = value as Blob & { name?: string };
      head += `; filename="${escapeName(file.name ?? 'blob')}"\r\nContent-Type: ${file.type || 'application/octet-stream'}\r\n\r\n`;
      chunks.push(enc.encode(head), new Uint8Array(await file.arrayBuffer()), enc.encode('\r\n'));
    }
  }
  chunks.push(enc.encode(`--${boundary}--\r\n`));

  const body = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
  let offset = 0;
  for (const c of chunks) {
    body.set(c, offset);
    offset += c.length;
  }
  return { body, contentType: `multipart/form-data; boundary=${boundary}` };
}
