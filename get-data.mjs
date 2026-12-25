#!/usr/bin/env node
// Gets the newest data of this site and unlocks it on your computer.   node get-data.mjs [folder]
// It asks for the site password, or takes it from the variable SITE_PASSWORD. The password is never sent anywhere.
import { webcrypto as C } from 'node:crypto'; import { inflateRawSync } from 'node:zlib'; import { mkdirSync, writeFileSync } from 'node:fs'; import { dirname, join, normalize, sep } from 'node:path';
const URL_ = 'https://mikemarmar.github.io/story-bp4rwwm6r2/data.bin', out = process.argv[2] || '.';
const ask = () => new Promise((ok, no) => { const i = process.stdin; if (!i.isTTY) return no(Error('Set SITE_PASSWORD, or run this in a terminal.')); process.stdout.write('Site password: '); i.setRawMode(true); i.setEncoding('utf8'); i.resume(); let s = ''; const f = t => { for (const c of t) { if (c === '\r' || c === '\n') { i.setRawMode(false); i.pause(); i.off('data', f); process.stdout.write('\n'); return ok(s) } if (c === '\u0003') process.exit(1); s = c === '\u007f' || c === '\b' ? s.slice(0, -1) : s + c } }; i.on('data', f) });
try {
  const pw = process.env.SITE_PASSWORD || await ask(), r = await fetch(URL_ + '?t=' + Date.now()); if (!r.ok) throw Error('Could not get the data: ' + r.status);
  const u = new Uint8Array(await r.arrayBuffer()), base = await C.subtle.importKey('raw', new TextEncoder().encode(pw.trim().toLowerCase()), 'PBKDF2', false, ['deriveKey']);
  const key = await C.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: u.slice(0, 16), iterations: 600000 }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  let z; try { z = Buffer.from(await C.subtle.decrypt({ name: 'AES-GCM', iv: u.slice(16, 28) }, key, u.slice(28))) } catch { throw Error('That password did not work.') }
  let p = z.lastIndexOf(Buffer.from('504b0506', 'hex')), n = z.readUInt16LE(p + 10), q = z.readUInt32LE(p + 16), last = '';
  for (let k = 0; k < n; k++) {
    const m = z.readUInt16LE(q + 10), size = z.readUInt32LE(q + 20), nl = z.readUInt16LE(q + 28), at = z.readUInt32LE(q + 42), name = z.toString('utf8', q + 46, q + 46 + nl), s = at + 30 + z.readUInt16LE(at + 26) + z.readUInt16LE(at + 28), b = z.subarray(s, s + size);
    const f = normalize(name); if (f.startsWith('..') || f.startsWith(sep)) throw Error('Bad file name'); mkdirSync(dirname(join(out, f)), { recursive: true }); writeFileSync(join(out, f), m ? inflateRawSync(b) : b); last = dirname(f).split(sep)[0]; q += 46 + nl + z.readUInt16LE(q + 30) + z.readUInt16LE(q + 32);
  }
  console.log(`${n} files are in ${join(out, last)}. Start with README.md. They are not locked, so keep them private.`);
} catch (e) { console.error(e.message); process.exit(1) }
