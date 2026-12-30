// tz5-conform core checks. Pure: takes the parsed tzip!228 vectors, returns results.
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { blake2b } from '@noble/hashes/blake2.js';

const hex = (s) => Uint8Array.from(s.match(/../g).map((b) => parseInt(b, 16)));
const toHex = (u) => Array.from(u, (b) => b.toString(16).padStart(2, '0')).join('');
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
const b2b256 = (m) => blake2b(m, { dkLen: 32 });

// Octez-specific SLH-DSA seed expansion, as described by the tzip!228 author on Agora:
// each of SK.seed, SK.prf, PK.seed is the first 16 bytes of
// Blake2b-256("tezos-slhdsa-keygen" || i || seed), i = 0, 1, 2.
// Not portable; tzip!229 defines the portable, mnemonic-based derivation.
const SLH_DOMAIN = new TextEncoder().encode('tezos-slhdsa-keygen');
function octezSlhSeed(seed32) {
  const part = (i) => b2b256(concat(SLH_DOMAIN, Uint8Array.of(i), seed32)).slice(0, 16);
  return concat(part(0), part(1), part(2));
}

function makeChecker(results) {
  return function check(id, desc, fn) {
    let status;
    let detail = '';
    try {
      const r = fn();
      if (typeof r === 'string') { status = 'skip'; detail = r; }
      else status = r === true ? 'pass' : 'fail';
    } catch (e) {
      status = 'error';
      detail = e.message;
    }
    results.push({ id, desc, status, detail });
  };
}

export function runChecks(v) {
  const results = [];
  const check = makeChecker(results);
  const keyByLabel = Object.fromEntries(v.keys.map((k) => [k.label, k]));
  const pkBytes = (k) => hex(k.public_key_bytes).slice(1); // drop the 1-byte Tezos key tag

  // 1. Key derivation from seeds
  for (const k of v.keys) {
    if (k.scheme === 'ml-dsa-44') {
      check(`keygen/${k.label}`, `ML-DSA-44 public key re-derives from its 32-byte seed`, () =>
        toHex(ml_dsa44.keygen(hex(k.seed)).publicKey) === toHex(pkBytes(k)));
    } else if (k.scheme === 'slh-dsa-sha2-128s') {
      check(`keygen/${k.label}`, `SLH-DSA-SHA2-128s public key re-derives with the Octez seed expansion`, () =>
        toHex(slh_dsa_sha2_128s.keygen(octezSlhSeed(hex(k.seed))).publicKey) === toHex(pkBytes(k)));
    }
  }

  // 2. Signed digest and signature verification
  for (const s of v.signatures) {
    const k = keyByLabel[s.key];
    if (!k) { check(`sig/${s.key}`, 'signature key present in key vectors', () => false); continue; }
    if (k.scheme === 'ml-dsa-44' || k.scheme === 'slh-dsa-sha2-128s' || k.scheme === 'ed25519') {
      check(`digest/${s.key}`, 'signed digest = Blake2b-256(watermark || message)', () =>
        toHex(b2b256(concat(hex(s.watermark), hex(s.message)))) === s.signed_digest);
    }
    if (k.scheme === 'ml-dsa-44') {
      check(`verify/${s.key}`, 'ML-DSA-44 signature verifies over the signed digest', () =>
        ml_dsa44.verify(hex(s.signature_bytes), hex(s.signed_digest), pkBytes(k)));
    } else if (k.scheme === 'slh-dsa-sha2-128s') {
      check(`verify/${s.key}`, 'SLH-DSA-SHA2-128s signature verifies over the signed digest', () =>
        slh_dsa_sha2_128s.verify(hex(s.signature_bytes), hex(s.signed_digest), pkBytes(k)));
    }
  }

  // 3. Keyring storage and authenticator hash
  if (v.keyring && v.constants?.keyring_code_hash_bytes) {
    check('keyring/authenticator', 'authenticator hash = Blake2b-256(keyring code hash || storage bytes)', () =>
      toHex(b2b256(concat(hex(v.constants.keyring_code_hash_bytes), hex(v.keyring.storage_bytes)))) === v.keyring.authenticator_hash);
    const byPk = Object.fromEntries(v.keys.map((k) => [k.public_key, k.public_key_bytes]));
    v.keyring.keys.forEach((entry, i) => {
      check(`keyring/key/${entry.name}`, 'keyring storage carries the same public key bytes as the key vectors', () =>
        v.keyring.storage_micheline[i]?.args?.[1]?.bytes === byPk[entry.public_key]);
    });
  }

  return results;
}
