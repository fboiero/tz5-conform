// Byte helpers and the Tezos encodings the checks need, written from the draft TZIPs.
import { blake2b } from '@noble/hashes/blake2.js';
import { sha256 } from '@noble/hashes/sha2.js';

export const hex = (s) => Uint8Array.from(s.match(/../g) ?? [], (b) => parseInt(b, 16));
export const toHex = (u) => Array.from(u, (b) => b.toString(16).padStart(2, '0')).join('');
export const utf8 = (s) => new TextEncoder().encode(s);
export const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
export const equal = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
export const b2b = (m, dkLen = 32) => blake2b(m, { dkLen });
export const u32 = (n) => Uint8Array.of(n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);

const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const checksum = (d) => sha256(sha256(d)).slice(0, 4);

export function b58encode(payload) {
  const d = concat(payload, checksum(payload));
  let n = BigInt('0x' + toHex(d));
  let s = '';
  while (n > 0n) { s = ALPHABET[Number(n % 58n)] + s; n /= 58n; }
  let z = 0;
  while (d[z] === 0) z++;
  return '1'.repeat(z) + s;
}

export function b58decode(s) {
  let n = 0n;
  for (const c of s) {
    const i = ALPHABET.indexOf(c);
    if (i < 0) throw new Error('not a Base58 character: ' + c);
    n = n * 58n + BigInt(i);
  }
  let h = n === 0n ? '' : n.toString(16);
  if (h.length % 2) h = '0' + h;
  let z = 0;
  while (s[z] === '1') z++;
  const d = concat(new Uint8Array(z), hex(h));
  const body = d.slice(0, -4);
  if (d.length < 5 || !equal(checksum(body), d.slice(-4))) throw new Error('bad checksum');
  return body;
}

export const PREFIX = {
  tz1: hex('06a19f'), tz4: hex('06a1a6'), tz5: hex('06a1a9'), tz6: hex('06a1ab'), tza: hex('06a1f1'),
  Net: hex('575200'),
  edpk: hex('0d0f25d9'), BLpk: hex('069587cc'), mdpk: hex('0d07ed43'), SLpk: hex('08cb2340'),
  edsig: hex('09f5cd8612'), BLsig: hex('28ab40cf'), mdsig: hex('019c2dd203'), SLsig: hex('02ef184b89'),
};

export function unprefix(s, name, len) {
  const d = b58decode(s);
  const p = PREFIX[name];
  if (!equal(d.slice(0, p.length), p)) throw new Error(`not a ${name} string`);
  const body = d.slice(p.length);
  if (len !== undefined && body.length !== len) throw new Error(`${name}: ${body.length} bytes, expected ${len}`);
  return body;
}

// SLsig is multipart: prefix || signature || checksum, cut into 1024-byte Base58Check parts.
export function signatureBytes(s) {
  if (s.startsWith('SLsig')) {
    const raw = concat(...s.split('.').map(b58decode));
    const d = raw.slice(0, -4);
    if (!equal(checksum(d), raw.slice(-4))) throw new Error('SLsig: bad global checksum');
    if (!equal(d.slice(0, 5), PREFIX.SLsig)) throw new Error('not an SLsig');
    return d.slice(5);
  }
  for (const p of ['edsig', 'BLsig', 'mdsig']) if (s.startsWith(p)) return unprefix(s, p);
  throw new Error('unknown signature prefix');
}

const PK = { edpk: 0, BLpk: 3, mdpk: 4, SLpk: 5 };
export function publicKeyBytes(s) {
  for (const [p, tag] of Object.entries(PK)) if (s.startsWith(p)) return concat(Uint8Array.of(tag), unprefix(s, p));
  throw new Error('unknown public key prefix');
}

const ACCOUNT = { tz1: 0x00, tz4: 0x03, tza: 0xff };
export function accountBytes(s) {
  for (const [p, tag] of Object.entries(ACCOUNT)) if (s.startsWith(p)) return concat(Uint8Array.of(tag), unprefix(s, p, 20));
  throw new Error('unknown address prefix');
}
export const chainBytes = (s) => unprefix(s, 'Net', 4);
