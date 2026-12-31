// Runs Taquito's signature and encoding checks against vectors/negative.json.
// Usage (from the repo root):  npm i --no-save @taquito/utils@25.2.0 && node scripts/taquito.mjs
import { readFileSync } from 'node:fs';
import * as T from '@taquito/utils';
import { hex, accountBytes, chainBytes, toHex } from '../src/bytes.mjs';
import { proofMessage } from '../src/keyring.mjs';

const neg = JSON.parse(readFileSync(new URL('../vectors/negative.json', import.meta.url)));
const P = T.PrefixV2;
const STATUS = ['no prefix matched', 'bad checksum', 'bad length', 'valid', 'prefix not allowed', 'bad encoding', 'other'];

function verify(c, k) {
  const pk = hex(k.public_key_bytes), proof = hex(k.proof_bytes);
  if (pk[0] !== 0 && pk[0] !== 4) return null; // Taquito has no SLH-DSA or BLS PoP check for keyrings here
  const ml = pk[0] === 4;
  const pkS = T.b58Encode(pk.slice(1), ml ? P.MLDSA44PublicKey : P.Ed25519PublicKey);
  const sigS = T.b58Encode(proof, ml ? P.MLDSA44Signature : P.Ed25519Signature);
  const msg = proofMessage(chainBytes(c.chain_id), accountBytes(c.account), pk);
  try { return T.verifySignature(toHex(msg), pkS, sigS); } catch { return false; }
}

let fail = 0;
const line = (id, ok, got) => { if (!ok) fail++; console.log(`${ok ? 'ok  ' : 'FAIL'} ${id}: ${got}`); };
for (const c of neg.controls) for (const k of c.keyring) {
  const r = verify(c, k); if (r !== null) line(`control/${k.name}`, r === true, r ? 'accepted' : 'rejected');
}
for (const v of neg.vectors.filter((v) => v.id.startsWith('proof/'))) {
  const k = v.keyring.find((x) => x.name === v.id.split('/')[1]);
  const r = k && verify(v, k); if (r !== null && r !== undefined) line(v.id, r === false, r ? 'accepted' : 'rejected');
}
const fn = { account: T.validateAddress, public_key: T.validatePublicKey, signature: T.validateSignature };
for (const s of neg.strings) {
  const r = fn[s.type](s.value);
  // tz5 is a valid implicit address in Taquito; the case only forbids it where a tza account is expected.
  console.log(`info ${s.id}: ${STATUS[r] ?? r}`);
}
console.log(fail ? `${fail} unexpected result(s)` : 'all proof checks as expected');
process.exit(fail ? 1 : 0);
