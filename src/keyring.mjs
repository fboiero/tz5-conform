// Executable model of the Vienna keyring rules, written from the drafts of tzip!228
// ("Stateful accounts", "tza accounts", "Rescue keys"). It does not use Octez code.
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bls12_381 } from '@noble/curves/bls12-381.js';
import { b2b, concat, u32, utf8, hex } from './bytes.mjs';

export const TAG = { ED25519: 0, BLS: 3, ML_DSA_44: 4, SLH_DSA: 5 };
export const SIZES = { // [public key, signature], without the tag
  0: [32, 64], 3: [48, 96], 4: [1312, 2420], 5: [32, 7856],
};
export const BLS_POP_DST = 'BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_';
export const KEYRING_CODE_HASH = b2b(utf8('tezos:native-keyring:1'));

export const proofMessage = (chain, account, pk, label = 'Tezos proof of possession') =>
  concat(utf8(label), chain, account, pk);

// Is `proof` a valid proof of possession of `pk` (tag included)?
export function verifyProof(chain, account, pk, proof) {
  const size = SIZES[pk[0]];
  if (!size || pk.length !== 1 + size[0] || proof.length !== size[1]) return false;
  const key = pk.slice(1);
  const msg = proofMessage(chain, account, pk);
  try {
    switch (pk[0]) {
      case TAG.ED25519: return ed25519.verify(proof, b2b(msg), key);
      case TAG.ML_DSA_44: return ml_dsa44.verify(proof, b2b(msg), key);
      case TAG.SLH_DSA: return slh_dsa_sha2_128s.verify(proof, b2b(msg), key);
      case TAG.BLS: {
        const s = bls12_381.longSignatures;
        return s.verify(proof, s.hash(msg, BLS_POP_DST), key);
      }
    }
  } catch { /* malformed input: not a valid proof */ }
  return false;
}

export function keyringStorage(entries) {
  const body = concat(...entries.map(({ name, pk }) => {
    const n = utf8(name);
    return concat(hex('070701'), u32(n.length), n, hex('0a'), u32(pk.length), pk);
  }));
  return concat(Uint8Array.of(2), u32(body.length), body);
}
export const authenticatorHash = (entries) => b2b(concat(KEYRING_CODE_HASH, keyringStorage(entries)));
export const tzaHash = (entries, salt) => b2b(concat(KEYRING_CODE_HASH, keyringStorage(entries), salt), 20);

// Returns 'ok' or the reason for refusal. Reasons are our own names; the drafts give a
// different error string per entry point, listed with each vector.
export function checkKeyring(chain, account, entries) {
  if (entries.length === 0) return 'empty';
  if (entries.length > 10) return 'too_many_keys';
  for (const { name } of entries) if (!/^[A-Za-z0-9_-]{1,31}$/.test(name)) return 'invalid_key_name';
  if (new Set(entries.map((e) => e.name)).size !== entries.length) return 'duplicate_key_name';
  if (!entries.some((e) => e.name === 'default')) return 'missing_default_key';
  const rescue = entries.find((e) => e.name === 'rescue_key');
  if (!rescue) return 'missing_rescue_key';
  if (rescue.pk[0] !== TAG.SLH_DSA) return 'invalid_rescue_scheme';
  for (const { pk } of entries) if (!SIZES[pk[0]] || pk.length !== 1 + SIZES[pk[0]][0]) return 'invalid_public_key';
  for (const { pk, proof } of entries) if (!verifyProof(chain, account, pk, proof)) return 'invalid_proof';
  return 'ok';
}
