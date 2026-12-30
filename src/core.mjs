// tz5-conform core checks. Pure: takes parsed vectors, returns results.
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { blake2b } from '@noble/hashes/blake2.js';

import { accountBytes, chainBytes, concat, hex, publicKeyBytes, signatureBytes, toHex, b58encode, PREFIX } from './bytes.mjs';
import { checkKeyring, tzaHash, verifyProof } from './keyring.mjs';

const b2b256 = (m) => blake2b(m, { dkLen: 32 });

// Octez-specific SLH-DSA seed expansion, as described by the tzip!228 author on Agora:
// each of SK.seed, SK.prf, PK.seed is the first 16 bytes of
// Blake2b-256("tezos-slhdsa-keygen" || i || seed), i = 0, 1, 2.
// Not portable; tzip!229 defines the portable, mnemonic-based derivation.
const SLH_DOMAIN = new TextEncoder().encode('tezos-slhdsa-keygen');
export function octezSlhSeed(seed32) {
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

  // 4. Proofs of possession, whole keyrings and tza addresses
  const proofOf = (id, chain, account, name, pk, proof) =>
    check(`${id}/${name}`, `proof of possession of ${name} verifies`, () => verifyProof(chain, account, pk, proof));
  const entriesOf = (list) => list.map((e) => {
    const [pk, proof] = e.args[1].args;
    return {
      name: e.args[0].string,
      pk: pk.bytes ? hex(pk.bytes) : publicKeyBytes(pk.string),
      proof: proof.bytes ? hex(proof.bytes) : signatureBytes(proof.string),
    };
  });
  const keyringOf = (id, chainId, address, list) => {
    const chain = chainBytes(chainId);
    const account = accountBytes(address);
    const entries = entriesOf(list);
    for (const e of entries) proofOf(id, chain, account, e.name, e.pk, e.proof);
    check(`${id}/accepted`, 'the keyring model accepts the keyring', () => checkKeyring(chain, account, entries) === 'ok');
    return entries;
  };
  (v.init_account ?? []).forEach((x, i) => {
    const c = x.operation.contents[0];
    const entries = keyringOf(`init_account/${i}`, x.chain_id, c.source, c.initial_keyring);
    check(`init_account/${i}/address`, 'tza address derives from the keyring and the salt', () =>
      b58encode(concat(PREFIX.tza, tzaHash(entries, hex(c.salt)))) === c.source);
  });
  if (v.keyring_changes) {
    const { add_key: add, set_keys: set } = v.keyring_changes;
    keyringOf('set_keys', set.operation.chain_id, set.operation.operation.contents[0].source, set.parameter_micheline);
    const [e] = entriesOf([add.parameter_micheline]);
    proofOf('add_key', chainBytes(add.operation.chain_id), accountBytes(add.operation.operation.contents[0].source), e.name, e.pk, e.proof);
  }
  if (v.upgrade) {
    const u = v.upgrade;
    proofOf('upgrade', chainBytes(u.chain_id), accountBytes(u.account), 'rescue_key', publicKeyBytes(u.rescue_public_key), signatureBytes(u.rescue_proof));
  }

  return results;
}

// Negative vectors: everything must be refused, keyrings for the expected reason.
const PARSE = {
  account: accountBytes,
  signature: (s) => { const b = signatureBytes(s); if (b.length !== 7856) throw new Error('bad length'); },
  public_key: (s) => { const b = publicKeyBytes(s); if (b.length !== { 0: 33, 3: 49, 4: 1313, 5: 33 }[b[0]]) throw new Error('bad length'); },
};
export function runNegativeChecks(n) {
  const results = [];
  const check = makeChecker(results);
  const parse = (x) => x.keyring.map((e) => ({ name: e.name, pk: hex(e.public_key_bytes), proof: hex(e.proof_bytes) }));
  n.controls.forEach((x, i) => check(`control/${i}`, 'the valid keyring behind the cases is accepted', () =>
    checkKeyring(chainBytes(x.chain_id), accountBytes(x.account), parse(x)) === 'ok'));
  for (const x of n.vectors) {
    check(x.id, x.description, () => {
      const entries = parse(x);
      // One broken rule per case: exactly one bad proof, or none when the fault is elsewhere.
      const badProofs = entries.filter((e) => !verifyProof(chainBytes(x.chain_id), accountBytes(x.account), e.pk, e.proof)).length;
      if (badProofs !== (x.reason === 'invalid_proof' ? 1 : 0)) throw new Error(`${badProofs} invalid proofs`);
      if (b58encode(concat(PREFIX.tza, tzaHash(entries, hex(x.salt)))) !== x.account) throw new Error('the case breaks a second rule: address');
      const got = checkKeyring(chainBytes(x.chain_id), accountBytes(x.account), entries);
      if (got !== x.reason) throw new Error(`got ${got}, expected ${x.reason}`);
      return true;
    });
  }
  for (const x of n.strings) check(x.id, x.description, () => { try { PARSE[x.type](x.value); } catch { return true; } return false; });
  return results;
}
