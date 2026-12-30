#!/usr/bin/env node
// tz5-conform v0.1: independent checks of the tzip!228 post-quantum account vectors.
// Uses @noble/post-quantum and @noble/hashes only; no Octez code.
//
// Usage:
//   node src/check.mjs                 # fetch the pinned vectors from GitLab
//   node src/check.mjs path/to/pq_test_vectors.json
//   VECTORS_REF=<commit> node src/check.mjs

import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { runChecks } from './core.mjs';

const PINNED_REF = process.env.VECTORS_REF || 'f77d071014b4892f590bdd7d23af75653eab72c9';
const SOURCE_PROJECT = '89935346'; // source project of tezos/tzip!228
const VECTORS_PATH = 'drafts/current/draft-pq-accounts/vectors/pq_test_vectors.json';

async function loadVectors(arg) {
  if (arg) return { json: JSON.parse(await readFile(arg, 'utf8')), source: arg };
  const url = `https://gitlab.com/api/v4/projects/${SOURCE_PROJECT}/repository/files/${encodeURIComponent(VECTORS_PATH)}/raw?ref=${PINNED_REF}`;
  const res = await fetch(url);
  if (!res.ok) throw new Error(`could not fetch vectors (${res.status}) from ${url}`);
  return { json: await res.json(), source: `tzip!228 @ ${PINNED_REF}` };
}

async function main() {
  const { json: v, source } = await loadVectors(process.argv[2]);
  const results = runChecks(v);
  const counts = results.reduce((c, r) => ((c[r.status] = (c[r.status] || 0) + 1), c), {});
  console.log(`tz5-conform v0.1 — vectors: ${source}`);
  for (const r of results) console.log(`${r.status.toUpperCase().padEnd(5)} ${r.id.padEnd(28)} ${r.desc}${r.detail ? ' — ' + r.detail : ''}`);
  console.log(`\n${results.length} checks: ${Object.entries(counts).map(([k, n]) => `${n} ${k}`).join(', ')}`);

  await mkdir('results', { recursive: true });
  await writeFile('results/latest.json', JSON.stringify({ source, date: new Date().toISOString(), counts, results }, null, 2));
  process.exit(results.some((r) => r.status === 'fail' || r.status === 'error') ? 1 : 0);
}

main().catch((e) => { console.error(e.message); process.exit(2); });
