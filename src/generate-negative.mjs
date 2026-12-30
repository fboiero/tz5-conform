#!/usr/bin/env node
// Writes vectors/negative.json: keyrings and strings that must be refused.
// Every case breaks exactly one rule of the tzip!228 drafts. Keys come from the public
// seeds of tzip!228 (Octez derivation) and signatures are deterministic, so the output
// is reproducible. NEVER use these keys.
import { writeFile, mkdir } from 'node:fs/promises';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s as slh } from '@noble/post-quantum/slh-dsa.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bls12_381 } from '@noble/curves/bls12-381.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { accountBytes, b2b, b58encode, chainBytes, concat, hex, PREFIX, toHex, utf8 } from './bytes.mjs';
import { BLS_POP_DST, proofMessage, tzaHash } from './keyring.mjs';
import { octezSlhSeed } from './core.mjs';

const DET = { extraEntropy: false };
const bls = bls12_381.longSignatures;
const tagged = (t, k) => concat(Uint8Array.of(t), k);

// ---- keys (tzip!228 seeds; "spare" ones are ours)
const edSk = hex('d491dd653dcd3d76d08ccfa52bc94d822b8a868ae4c102819c0805e1b052011d');
const ml = ml_dsa44.keygen(hex('9feababa6c14ce6f9118a280e97d1fcb2dab5af532e4a903902cca6676018085'));
const slhKey = slh.keygen(octezSlhSeed(hex('36835b3dd43a4b6732fb721b0b4526016b6c7859428125fa3d0f00b394a0f710')));
const rescue = slh.keygen(octezSlhSeed(hex('5e3bbe92d00a72ccd8dbdc608b1ddc55843a8cd964ef02cd2a708ad32d289f26')));
const blsSk = (() => { // RFC-style BLS KeyGen, as Octez does
  const okm = hkdf(sha256, concat(hex('50beef21ead0266c6e648f142b1e83f533808e59c892dc81477f7f84cf97cab6'), Uint8Array.of(0)), sha256(utf8('BLS-SIG-KEYGEN-SALT-')), Uint8Array.of(0, 48), 48);
  const { Fr } = bls12_381.fields;
  return Fr.toBytes(Fr.create(BigInt('0x' + toHex(okm))));
})();

const edSigner = (sk) => ({ pk: tagged(0, ed25519.getPublicKey(sk)), sign: (m) => ed25519.sign(b2b(m), sk), raw: (m) => ed25519.sign(m, sk) });
const K = {
  ed: edSigner(edSk),
  ml: { pk: tagged(4, ml.publicKey), sign: (m, o) => ml_dsa44.sign(b2b(m), ml.secretKey, { ...DET, ...o }), raw: (m) => ml_dsa44.sign(m, ml.secretKey, DET) },
  slh: { pk: tagged(5, slhKey.publicKey), sign: (m) => slh.sign(b2b(m), slhKey.secretKey, DET) },
  rescue: { pk: tagged(5, rescue.publicKey), sign: (m, o) => slh.sign(b2b(m), rescue.secretKey, { ...DET, ...o }), raw: (m) => slh.sign(m, rescue.secretKey, DET) },
  bls: { pk: tagged(3, bls.getPublicKey(blsSk).toBytes()), sign: (m, dst = BLS_POP_DST) => bls.sign(bls.hash(m, dst), blsSk).toBytes() },
};

const CHAIN = 'NetXdQprcVkpaWU';
const chain = chainBytes(CHAIN);
const SALT = hex('73616c74');
const tza = (entries) => b58encode(concat(PREFIX.tza, tzaHash(entries, SALT)));
const msg = (acc, pk, label) => proofMessage(chain, accountBytes(acc), pk, label);

// A keyring of [name, signer] with its own tza address and valid proofs.
const slhCache = new Map(); // SLH-DSA signing is slow
function keyring(list) {
  const entries = list.map(([name, k]) => ({ name, pk: k.pk, signer: k }));
  const account = tza(entries);
  return { account, entries: entries.map(({ name, pk, signer }) => {
    const id = account + toHex(pk).slice(0, 40);
    if (!slhCache.has(id)) slhCache.set(id, signer.sign(msg(account, pk)));
    return { name, pk, proof: slhCache.get(id) };
  }) };
}

const vectors = [];
const strings = [];
const PROOF = { init_account: 'validate.operation.invalid_keyring_proof', set_keys: 'authenticator: invalid_keyring_proof' };
// A length error may be caught earlier, when the operation or the parameter is decoded.
const LENGTH = { init_account: 'validate.operation.invalid_keyring_proof', set_keys: null };
function push(id, description, kr, reason, errors) {
  vectors.push({ id, description, chain_id: CHAIN, account: kr.account, salt: toHex(SALT), reason, octez_errors: errors,
    keyring: kr.entries.map((e) => ({ name: e.name, public_key_bytes: toHex(e.pk), proof_bytes: toHex(e.proof) })) });
}
const withProof = (kr, name, proof) => ({ ...kr, entries: kr.entries.map((e) => (e.name === name ? { ...e, proof } : e)) });
const badProof = (id, description, kr, name, proof, errors = PROOF) => push(id, description, withProof(kr, name, proof), 'invalid_proof', errors);

const base = keyring([['default', K.ed], ['pq', K.ml], ['rescue_key', K.rescue]]); // tzip!228 init_account[0]
const withBls = keyring([['default', K.ed], ['bls', K.bls], ['rescue_key', K.rescue]]); // init_account[2]
const flip = (u, i) => { const v = u.slice(); v[i] ^= 1; return v; };
const get = (kr, n) => kr.entries.find((e) => e.name === n).proof;

// ---- proofs of possession
const signers = { default: K.ed, pq: K.ml, rescue_key: K.rescue };
const other = withBls.account;
const GHOSTNET = hex('af1864d9'); // any other chain id
for (const [n, k] of Object.entries(signers)) {
  badProof(`proof/${n}/other-account`, `proof of ${n} made for another account`, base, n, k.sign(msg(other, k.pk)));
  badProof(`proof/${n}/other-chain`, `proof of ${n} made for another chain`, base, n, k.sign(proofMessage(GHOSTNET, accountBytes(base.account), k.pk)));
  badProof(`proof/${n}/bit-flip`, `proof of ${n} with one bit flipped`, base, n, flip(get(base, n), 40));
  badProof(`proof/${n}/consensus-label`, `proof of ${n} made with the "Tezos consensus key" label`, base, n, k.sign(msg(base.account, k.pk, 'Tezos consensus key')));
  badProof(`proof/${n}/empty`, `empty proof of ${n}`, base, n, new Uint8Array(0), LENGTH);
  badProof(`proof/${n}/truncated`, `proof of ${n} without its last byte`, base, n, get(base, n).slice(0, -1), LENGTH);
  badProof(`proof/${n}/padded`, `proof of ${n} followed by a zero byte`, base, n, concat(get(base, n), Uint8Array.of(0)), LENGTH);
  badProof(`proof/${n}/no-prehash`, `proof of ${n} over the message itself, not its Blake2b-256 digest`, base, n, k.raw(msg(base.account, k.pk)));
}
{
  const a = accountBytes(base.account);
  const pk = K.rescue.pk;
  badProof('proof/rescue_key/other-key', 'proof of the rescue key signed by another SLH-DSA key', base, 'rescue_key', K.slh.sign(msg(base.account, pk)));
  badProof('proof/rescue_key/watermarked', 'proof of the rescue key with the 0x03 operation watermark', base, 'rescue_key', K.rescue.sign(concat(Uint8Array.of(3), msg(base.account, pk))));
  badProof('proof/rescue_key/account-without-tag', 'account given as 20 bytes, without its tag', base, 'rescue_key', K.rescue.sign(proofMessage(chain, a.slice(1), pk)));
  badProof('proof/rescue_key/key-without-tag', 'public key given without its tag', base, 'rescue_key', K.rescue.sign(proofMessage(chain, a, pk.slice(1))));
  badProof('proof/rescue_key/context', 'FIPS 205 context string not empty', base, 'rescue_key', K.rescue.sign(msg(base.account, pk), { context: utf8('tezos') }));
  badProof('proof/pq/context', 'FIPS 204 context string not empty', base, 'pq', K.ml.sign(msg(base.account, K.ml.pk), { context: utf8('tezos') }));
}

// ---- BLS
{
  const pk = K.bls.pk;
  const SIG_DST = 'BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_';
  badProof('proof/bls/signature-domain', 'BLS proof made in the domain of ordinary signatures', withBls, 'bls', K.bls.sign(msg(withBls.account, pk), SIG_DST));
  badProof('proof/bls/reveal-proof', 'BLS proof of a tz4 Reveal: it signs the public key alone', withBls, 'bls', K.bls.sign(pk.slice(1)));
  badProof('proof/bls/prehashed', 'BLS proof over the Blake2b-256 digest: BLS signs the message itself', withBls, 'bls', K.bls.sign(b2b(msg(withBls.account, pk))));
}

// ---- non-canonical ML-DSA hints (FIPS 204, Algorithm 21, HintBitUnpack)
{
  const OMEGA = 80, HK = 4;
  const at = 2420 - OMEGA - HK;
  const good = get(base, 'pq');
  const ends = [...good.slice(at + OMEGA)];
  const total = ends[HK - 1];
  let from = 0, poly = -1;
  for (let i = 0; i < HK && poly < 0; i++) { if (ends[i] - from >= 2) poly = i; else from = ends[i]; }
  if (poly < 0 || total >= OMEGA) throw new Error('the base signature does not suit the hint cases');
  const edit = (f) => { const s = good.slice(); f(s); return s; };
  badProof('proof/pq/hint-order', 'ML-DSA hint indices of one polynomial not in increasing order (same hint bits)', base, 'pq', edit((s) => { const p = at + from; [s[p], s[p + 1]] = [s[p + 1], s[p]]; }));
  badProof('proof/pq/hint-padding', 'ML-DSA hint with a non-zero unused byte (same hint bits)', base, 'pq', edit((s) => { s[at + OMEGA - 1] = 1; }));
  badProof('proof/pq/hint-repeated', 'ML-DSA hint index given twice in one polynomial', base, 'pq', edit((s) => { s[at + from + 1] = s[at + from]; }));
  badProof('proof/pq/hint-count', 'ML-DSA hint count above omega = 80', base, 'pq', edit((s) => { s[at + OMEGA + HK - 1] = OMEGA + 1; }));
}

// ---- keyring rules
const same = (e) => ({ init_account: e, set_keys: e });
const scheme = same('rescue_key.invalid_scheme');
push('keyring/rescue-ed25519', 'rescue key of scheme Ed25519, with a valid proof', keyring([['default', K.ed], ['rescue_key', K.ed]]), 'invalid_rescue_scheme', scheme);
push('keyring/rescue-ml-dsa-44', 'rescue key of scheme ML-DSA-44, with a valid proof', keyring([['default', K.ed], ['rescue_key', K.ml]]), 'invalid_rescue_scheme', scheme);
push('keyring/rescue-bls', 'rescue key of scheme BLS, with a valid proof', keyring([['default', K.ed], ['rescue_key', K.bls]]), 'invalid_rescue_scheme', scheme);
push('keyring/no-rescue', 'keyring without a rescue key', keyring([['default', K.ed], ['pq', K.ml]]), 'missing_rescue_key', same('rescue_key.missing'));
push('keyring/no-default', 'keyring without a default key', keyring([['pq', K.ml], ['rescue_key', K.rescue]]), 'missing_default_key', same('contract.manager.missing_default_key'));
push('keyring/duplicate-name', 'two keys under one name', keyring([['default', K.ed], ['pq', K.ml], ['pq', K.bls], ['rescue_key', K.rescue]]), 'duplicate_key_name', same('contract.manager.duplicate_key_name'));
push('keyring/empty', 'empty keyring', keyring([]), 'empty', { init_account: 'authenticator.invalid_initial_storage', set_keys: 'authenticator: empty_key_list' });
{
  const nine = Array.from({ length: 9 }, (_, i) => [`k${i}`, edSigner(b2b(utf8(`tz5-conform spare ${i}`)))]);
  push('keyring/eleven-keys', 'keyring of 11 keys (the limit is 10)', keyring([['default', K.ed], ...nine, ['rescue_key', K.rescue]]), 'too_many_keys', { init_account: 'authenticator.invalid_initial_storage', set_keys: 'authenticator: too_many_keys' });
}
const NAME = { init_account: 'authenticator.invalid_key_name', set_keys: 'authenticator: invalid_key_name' };
for (const [id, name, d] of [['empty', '', 'empty key name'], ['32-bytes', 'a'.repeat(32), 'key name of 32 bytes (the limit is 31)'], ['space', 'my key', 'key name with a space'], ['dot', 'pq.1', 'key name with a dot']])
  push(`keyring/name-${id}`, d, keyring([['default', K.ed], [name, K.ml], ['rescue_key', K.rescue]]), 'invalid_key_name', NAME);

// ---- strings
const str = (id, type, description, value) => strings.push({ id, type, description, value });
const hash = accountBytes(base.account).slice(1);
str('string/tza-19-bytes', 'account', 'tza address of a 19-byte hash', b58encode(concat(PREFIX.tza, hash.slice(1))));
str('string/tza-21-bytes', 'account', 'tza address of a 21-byte hash', b58encode(concat(PREFIX.tza, hash, Uint8Array.of(0))));
str('string/tza-checksum', 'account', 'tza address with its last character changed', base.account.slice(0, -1) + (base.account.endsWith('1') ? '2' : '1'));
str('string/tz5-as-account', 'account', 'tz5 key hash used as an address', b58encode(concat(PREFIX.tz5, b2b(ml.publicKey, 20))));
str('string/tz6-as-account', 'account', 'tz6 key hash used as an address', b58encode(concat(PREFIX.tz6, b2b(rescue.publicKey, 20))));
str('string/mdpk-short', 'public_key', 'mdpk public key of 1311 bytes', b58encode(concat(PREFIX.mdpk, ml.publicKey.slice(0, -1))));
str('string/SLpk-short', 'public_key', 'SLpk public key of 31 bytes', b58encode(concat(PREFIX.SLpk, rescue.publicKey.slice(0, -1))));
{
  const raw = concat(PREFIX.SLsig, get(base, 'rescue_key'));
  const all = concat(raw, sha256(sha256(raw)).slice(0, 4));
  const parts = [];
  for (let i = 0; i < all.length; i += 1024) parts.push(b58encode(all.slice(i, i + 1024)));
  const swapped = parts.slice(); [swapped[2], swapped[3]] = [swapped[3], swapped[2]];
  str('string/SLsig-swapped-parts', 'signature', 'SLsig with parts 3 and 4 swapped: each part checksum is valid', swapped.join('.'));
  str('string/SLsig-missing-part', 'signature', 'SLsig without its fifth part', parts.filter((_, i) => i !== 4).join('.'));
}

const out = {
  description: 'Negative vectors for the keyrings, proofs of possession and encodings of tezos/tzip!228. Everything in `vectors` and `strings` must be refused; `controls` are the two valid keyrings that the cases start from, and must be accepted. Each case breaks one rule. `reason` is a name of tz5-conform; `octez_errors` is the error that the drafts give for Init_account and %set_keys (null: not specified). The error names come from the text of the drafts and have not been checked against Octez. The keys are public: never use them.',
  spec: 'tezos/tzip!228 @ f77d071014b4892f590bdd7d23af75653eab72c9',
  controls: [base, withBls].map((kr) => ({ chain_id: CHAIN, account: kr.account, salt: toHex(SALT), keyring: kr.entries.map((e) => ({ name: e.name, public_key_bytes: toHex(e.pk), proof_bytes: toHex(e.proof) })) })),
  vectors, strings,
};
await mkdir('vectors', { recursive: true });
await writeFile('vectors/negative.json', JSON.stringify(out, null, 1) + '\n');
console.log(`${vectors.length} keyrings, ${strings.length} strings`);
