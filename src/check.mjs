#!/usr/bin/env node
// tz5-conform: independent checks of the Tezos post-quantum account drafts.
//   1. tzip!228 vectors (accounts, keyrings, proofs of possession)
//   2. tzip!229 vectors (keys from a mnemonic)
//   3. our negative vectors, against our model of the rules
// Uses the noble libraries only; no Octez code.
//
// Usage:
//   node src/check.mjs                                # fetch the pinned vectors from GitLab
//   node src/check.mjs pq_test_vectors.json [pq_hd_vectors.json]   # local copies
//   VECTORS_REF=<commit> HD_VECTORS_REF=<commit> node src/check.mjs

import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { runChecks, runNegativeChecks } from './core.mjs';
import { runHdChecks } from './hd.mjs';

const SOURCE_PROJECT = '89935346'; // source project of tzip!228 and tzip!229
const ACCOUNTS = { name: 'tzip!228', ref: process.env.VECTORS_REF || 'f77d071014b4892f590bdd7d23af75653eab72c9', path: 'drafts/current/draft-pq-accounts/vectors/pq_test_vectors.json' };
const HD = { name: 'tzip!229', ref: process.env.HD_VECTORS_REF || 'ccaa91b86a322f11b90d3182e7d17f599a618459', path: 'drafts/current/draft-pq-key-derivation/vectors/pq_hd_vectors.json' };

async function load({ name, ref, path }, file) {
  if (file) return { json: JSON.parse(await readFile(file, 'utf8')), source: file };
  const url = `https://gitlab.com/api/v4/projects/${SOURCE_PROJECT}/repository/files/${encodeURIComponent(path)}/raw?ref=${ref}`;
  const res = await fetch(url);
  if (!res.ok) throw new Error(`could not fetch vectors (${res.status}) from ${url}`);
  return { json: await res.json(), source: `${name} @ ${ref}` };
}

async function main() {
  const [accountsFile, hdFile] = process.argv.slice(2);
  const groups = [];
  const a = await load(ACCOUNTS, accountsFile);
  groups.push({ source: a.source, results: runChecks(a.json) });
  if (!accountsFile || hdFile) {
    const h = await load(HD, hdFile);
    groups.push({ source: h.source, results: runHdChecks(h.json) });
  }
  const negative = JSON.parse(await readFile(new URL('../vectors/negative.json', import.meta.url), 'utf8'));
  groups.push({ source: 'vectors/negative.json', results: runNegativeChecks(negative) });

  for (const g of groups) {
    console.log(`\n${g.source}`);
    for (const r of g.results) console.log(`${r.status.toUpperCase().padEnd(5)} ${r.id.padEnd(36)} ${r.desc}${r.detail ? ' — ' + r.detail : ''}`);
    console.log(`${g.results.length} checks, ${g.results.filter((r) => r.status === 'pass').length} pass`);
  }
  await mkdir('results', { recursive: true });
  await writeFile('results/latest.json', JSON.stringify({ date: new Date().toISOString(), groups }, null, 2));
  process.exit(groups.some((g) => g.results.some((r) => r.status === 'fail' || r.status === 'error')) ? 1 : 0);
}

main().catch((e) => { console.error(e.message); process.exit(2); });
