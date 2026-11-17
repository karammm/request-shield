// encodeMultipart produces bodies the platform's own multipart parser reads back exactly.
import assert from 'node:assert/strict';
import { encodeMultipart } from '@request-shield/core';
import { parseFormData } from '@request-shield/server';

const bin = new Uint8Array(256).map((_, i) => i); // every byte value, incl. CR/LF and boundary-ish bytes
const form = new FormData();
form.append('title', 'Résumé ✓');
form.append('multi\nline', 'a\nb\r\nc\rd');
form.append('quote"name', 'x');
form.append('tags', 'one');
form.append('tags', 'two');
form.append('avatar', new File([bin], 'me "pic".png', { type: 'image/png' }));
form.append('blob', new Blob(['plain']));

const { body, contentType } = await encodeMultipart(form, 'XyZ');
assert.equal(contentType, 'multipart/form-data; boundary=XyZ');
const text = new TextDecoder('latin1').decode(body);
assert.ok(text.endsWith('--XyZ--\r\n'));
assert.ok(text.includes('name="multi%0D%0Aline"'), 'names: newline -> CRLF, then escaped');
assert.ok(text.includes('filename="me %22pic%22.png"'), 'filenames escape quotes');

const parsed = await parseFormData(body, contentType);
assert.equal(parsed.get('title'), 'Résumé ✓');
assert.equal(parsed.get('multi\r\nline'), 'a\r\nb\r\nc\r\nd', 'values normalized to CRLF like browsers');
assert.equal(parsed.get('quote"name'), 'x', 'escaped names decode back');
assert.deepEqual(parsed.getAll('tags'), ['one', 'two']);
const avatar = parsed.get('avatar');
assert.equal(avatar.type, 'image/png');
assert.deepEqual(new Uint8Array(await avatar.arrayBuffer()), bin, 'binary file bytes survive intact');
assert.equal(parsed.get('blob').name, 'blob');
assert.equal(await parsed.get('blob').text(), 'plain');

// Byte-for-byte identical to the platform's own spec-compliant encoder (same boundary).
const native = new Uint8Array(await new Request('http://x', { method: 'POST', body: form }).arrayBuffer());
const nativeBoundary = new TextDecoder('latin1').decode(native).match(/^--(.+?)\r\n/)[1];
const ours = (await encodeMultipart(form, nativeBoundary)).body;
assert.deepEqual(ours, native, 'matches the built-in multipart encoder byte for byte');

const a = await encodeMultipart(form), b = await encodeMultipart(form);
assert.notEqual(a.contentType, b.contentType, 'random boundary per request');
console.log('multipart encoder: matches native encoder byte-for-byte, round-trips text/binary/escaping');
