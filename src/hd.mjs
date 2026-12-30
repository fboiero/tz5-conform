// tzip!229: post-quantum keys from a mnemonic (BIP-39 + SLIP-21 / 27 / 28).
import { hmac } from '@noble/hashes/hmac.js';
import { pbkdf2 } from '@noble/hashes/pbkdf2.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { b2b, b58encode, concat, PREFIX, toHex, utf8, hex } from './bytes.mjs';

export const INPUTS = {
  'ML-DSA-44': [['seed', 32]],
  'SLH-DSA-SHA2-128s': [['SK.seed', 16], ['SK.prf', 16], ['PK.seed', 16]],
};

export const bip39Seed = (mnemonic, passphrase = '') =>
  pbkdf2(sha512, utf8(mnemonic.normalize('NFKD')), utf8(('mnemonic' + passphrase).normalize('NFKD')), { c: 2048, dkLen: 64 });

export function slip21Key(master, labels) {
  let node = hmac(sha512, utf8('Symmetric key seed'), master);
  for (const l of labels) node = hmac(sha512, node.slice(0, 32), concat(Uint8Array.of(0), utf8(l)));
  return node.slice(32);
}

export const inputValues = (master, path, scheme) =>
  Object.fromEntries(INPUTS[scheme].map(([label, n]) => [label, slip21Key(master, [...path, label]).slice(0, n)]));

export function publicKey(scheme, iv) {
  if (scheme === 'ML-DSA-44') return ml_dsa44.keygen(iv.seed).publicKey;
  return slh_dsa_sha2_128s.keygen(concat(iv['SK.seed'], iv['SK.prf'], iv['PK.seed'])).publicKey;
}

function deriveVector(master, path, scheme) {
  const iv = inputValues(master, path, scheme);
  const pk = publicKey(scheme, iv);
  const slh = scheme !== 'ML-DSA-44';
  return {
    input_values: Object.fromEntries(Object.entries(iv).map(([k, x]) => [k, toHex(x)])),
    public_key_sha256: toHex(sha256(pk)),
    public_key_hash: b58encode(concat(slh ? PREFIX.tz6 : PREFIX.tz5, b2b(pk, 20))),
    ...(slh ? { public_key: b58encode(concat(PREFIX.SLpk, pk)) } : {}),
  };
}

export function runHdChecks(vectors) {
  return vectors.map((v, i) => {
    const got = deriveVector(bip39Seed(v.mnemonic, v.passphrase), v.path, v.scheme);
    const bad = Object.keys(got).filter((k) => JSON.stringify(got[k]) !== JSON.stringify(v[k]));
    return { id: `hd/${i}`, desc: `${v.description}${v.passphrase ? ' (passphrase)' : ''}`, status: bad.length ? 'fail' : 'pass', detail: bad.join(', ') };
  });
}

// SLIP-27's own vectors, for the schemes that Tezos uses.
export const SLIP27_MASTER = hex('c76c4ac4f4e4a00d6b274d5c39c700bb4a7ddc04fbc6f78e85ca75007b5b495f74a9043eeb77bdd53aa6fc3a0e31462270316fa04b8c19114c8798706cd02ac8');
export function runSlip27Checks(vectors) {
  return vectors.filter((v) => INPUTS[v.scheme]).map((v, i) => {
    const got = deriveVector(SLIP27_MASTER, v.path, v.scheme);
    const ok = JSON.stringify(got.input_values) === JSON.stringify(v.input_values) && got.public_key_sha256 === v.public_key_hash;
    return { id: `slip27/${i}`, desc: v.description, status: ok ? 'pass' : 'fail', detail: '' };
  });
}
