import { describe, expect, it, vi, beforeEach, afterEach } from 'vitest';
import fs from 'fs';
import path from 'path';
import { NativeProver } from '../../src/proof/provers/prover';
import { CircuitId } from '../../src/circuits';
import { ICircuitStorage } from '../../src/storage/interfaces';
import { byteEncoder } from '../../src';

const FIXTURES = path.join(__dirname, '../circuits/testdata/v4');

const readJson = (dir: string, file: string) =>
  JSON.parse(fs.readFileSync(path.join(FIXTURES, dir, file), 'utf-8'));

const V4_FIXTURE_DIRS = [
  'authV4',
  'authV4-8-32',
  'credentialAtomicQueryV4',
  'credentialAtomicQueryV4-16-16-64',
  'linkedMultiQueryV2',
  'linkedMultiQuery3V2',
  'linkedMultiQuery5V2'
];

const storageFor = (dir: string): ICircuitStorage =>
  ({
    loadCircuitData: async () => ({
      verificationKey: byteEncoder.encode(
        fs.readFileSync(path.join(FIXTURES, dir, 'verification_key.json'), 'utf-8')
      )
    })
  } as unknown as ICircuitStorage);

describe('NativeProver verifies V4 (bls12381) proofs', () => {
  beforeEach(() => {
    // NativeProver.verify logs caught errors; keep negative-case output quiet
    vi.spyOn(console, 'log').mockImplementation(() => undefined);
  });
  afterEach(() => vi.restoreAllMocks());

  it('verifies the reference authV4 proof', async () => {
    const prover = new NativeProver(storageFor('authV4'));
    const zkp = {
      proof: readJson('authV4', 'proof.json'),
      pub_signals: readJson('authV4', 'public.json')
    };
    expect(await prover.verify(zkp, CircuitId.AuthV4)).toBe(true);
  });

  it('verifies the reference credentialAtomicQueryV4 proof', async () => {
    const dir = 'credentialAtomicQueryV4';
    const prover = new NativeProver(storageFor(dir));
    const zkp = { proof: readJson(dir, 'proof.json'), pub_signals: readJson(dir, 'public.json') };
    expect(await prover.verify(zkp, CircuitId.AtomicQueryV4)).toBe(true);
  });

  it('rejects a V4 proof whose first public signal was altered', async () => {
    const prover = new NativeProver(storageFor('authV4'));
    const pub_signals: string[] = readJson('authV4', 'public.json');
    const tampered = [...pub_signals];
    tampered[0] = '1';
    expect(
      await prover.verify(
        { proof: readJson('authV4', 'proof.json'), pub_signals: tampered },
        CircuitId.AuthV4
      )
    ).toBe(false);
  });

  it('throws on an unknown circuit id rather than reporting the proof invalid', async () => {
    const prover = new NativeProver(storageFor('authV4'));
    const zkp = {
      proof: readJson('authV4', 'proof.json'),
      pub_signals: readJson('authV4', 'public.json')
    };
    await expect(prover.verify(zkp, 'unknown-id' as CircuitId)).rejects.toThrow(
      /unknown circuit id unknown-id/
    );
  });

  it('every committed V4 verification key declares the bls12381 curve', () => {
    for (const dir of V4_FIXTURE_DIRS) {
      expect(readJson(dir, 'verification_key.json').curve, dir).toBe('bls12381');
    }
  });
});
