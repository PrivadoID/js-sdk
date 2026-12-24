#!/usr/bin/env node
/**
 * Copies the V4 (BLS12-381) circuit artifacts into `tests/proofs/testdata/`, the
 * directory `FSCircuitStorage` reads and `.gitignore` excludes.
 *
 * The V4 artifacts are not published at circuits.privado.id yet, so until they are
 * the only source is a local build of github.com/iden3/circuits. Point
 * `CIRCUITS_BUILD_DIR` at that build directory (default `../../iden3/circuits/build`,
 * resolved from the repository root).
 *
 * Usage:
 *   node scripts/fetch-v4-circuits.mjs
 *   CIRCUITS_BUILD_DIR=/path/to/circuits/build node scripts/fetch-v4-circuits.mjs
 */
import { copyFileSync, existsSync, mkdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/**
 * The circuits this SDK can exercise. `credentialAtomicQueryV4OnChain`,
 * `credentialAtomicQueryV4OnChain-16-16-64-16-32` and `stateTransitionV4` are built
 * upstream but are deliberately out of scope here, so they are not copied.
 */
const CIRCUITS = [
  'authV4',
  'authV4-8-32',
  'credentialAtomicQueryV4',
  'credentialAtomicQueryV4-16-16-64',
  'linkedMultiQuery3V2',
  'linkedMultiQuery5V2',
  'linkedMultiQueryV2'
];

/** The three files `FSCircuitStorage.loadCircuitData` reads. */
const FILES = ['circuit.wasm', 'circuit_final.zkey', 'verification_key.json'];

const sourceDir = path.resolve(
  ROOT,
  process.env.CIRCUITS_BUILD_DIR ?? path.join('..', '..', 'iden3', 'circuits', 'build')
);
const targetDir = path.join(ROOT, 'tests', 'proofs', 'testdata');

if (!existsSync(sourceDir)) {
  console.error(
    `circuits build directory not found: ${sourceDir}\n` +
      'Build github.com/iden3/circuits or set CIRCUITS_BUILD_DIR to an existing build.'
  );
  process.exit(1);
}

const mb = (bytes) => `${(bytes / 1024 / 1024).toFixed(1)} MB`;

let copiedBytes = 0;
let copiedCircuits = 0;
const missing = [];

for (const circuit of CIRCUITS) {
  const from = path.join(sourceDir, circuit);
  if (!existsSync(from)) {
    missing.push(circuit);
    continue;
  }
  const to = path.join(targetDir, circuit);
  mkdirSync(to, { recursive: true });
  let complete = true;
  for (const file of FILES) {
    const src = path.join(from, file);
    if (!existsSync(src)) {
      missing.push(`${circuit}/${file}`);
      complete = false;
      continue;
    }
    copyFileSync(src, path.join(to, file));
    const size = statSync(src).size;
    copiedBytes += size;
    console.log(`copied ${circuit}/${file} (${mb(size)})`);
  }
  // only a circuit with all three files is usable, so a partial copy is not counted
  if (complete) {
    copiedCircuits++;
  }
}

console.log(`\n${sourceDir} -> ${targetDir}`);
console.log(`${copiedCircuits}/${CIRCUITS.length} circuits, ${mb(copiedBytes)} copied`);

if (missing.length) {
  console.error(`\nmissing in ${sourceDir}:\n  ${missing.join('\n  ')}`);
  process.exit(1);
}
