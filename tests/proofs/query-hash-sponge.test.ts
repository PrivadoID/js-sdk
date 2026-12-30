import { describe, expect, it } from 'vitest';
import { Poseidon } from '@iden3/js-crypto';
import { SchemaHash } from '@iden3/js-iden3-core';
import { calculateQueryHashV3, spongeHash } from '../../src/proof/verifiers/query-hash';
import {
  BLS12381,
  BN254,
  defaultValueArraySize,
  prepareCircuitArrayValues
} from '../../src/circuits';
import type { Curve } from '../../src/circuits';
import { poseidonForCurve } from '../../src/kms';

/** What the circuits pass to `SpongeHash`, and what the query hash uses. */
const FRAME_SIZE = 6;

const schema = SchemaHash.newSchemaHashFromInt(1234567890n);

const curves: [string, Curve][] = [
  ['BN254', BN254],
  ['BLS12-381', BLS12381]
];

const makeValues = (n: number) => Array.from({ length: n }, (_, i) => BigInt(i + 1) * 7919n);

/**
 * The V3 query hash over BN254, computed with the Poseidon byte sponge that
 * @iden3/js-crypto publishes. query-hash.ts builds the sponge from `hash` instead,
 * so it can run on a curve that has no sponge; this is what pins the two to the
 * same output, and so pins the query hash to what the circuits check against.
 */
const referenceQueryHash = (
  values: bigint[],
  slotIndex: number,
  operator: number,
  claimPathKey: number,
  valueArraySize: number,
  merklized: number,
  isRevocationChecked: number,
  verifierID: string,
  nullifierSessionID: number
): bigint => {
  const expValue = prepareCircuitArrayValues(values, defaultValueArraySize);
  const valueHash = Poseidon.spongeHashX(expValue, FRAME_SIZE);
  const firstPartQueryHash = Poseidon.hash([
    schema.bigInt(),
    BigInt(slotIndex),
    BigInt(operator),
    BigInt(claimPathKey),
    BigInt(merklized),
    valueHash
  ]);
  return Poseidon.hash([
    firstPartQueryHash,
    BigInt(valueArraySize),
    BigInt(isRevocationChecked),
    BigInt(verifierID),
    BigInt(nullifierSessionID),
    0n
  ]);
};

describe('query hash sponge', () => {
  // Lengths either side of the frame boundaries the sponge chunks on: the first
  // permutation takes 6 and every later one takes 5.
  it.each([0, 1, 5, 6, 7, 10, 11, 16, 31, 63, 64])(
    'over %i values matches the js-crypto BN254 sponge',
    (n) => {
      const values = makeValues(n);
      expect(calculateQueryHashV3(values, schema, 2, 1, 0, n, 1, 1, '42', 0)).toBe(
        referenceQueryHash(values, 2, 1, 0, n, 1, 1, '42', 0)
      );
    }
  );

  it('computes in the curve it is given', () => {
    const args = [makeValues(1), schema, 2, 1, 0, 1, 1, 0, '0', 0] as const;

    const bn254 = calculateQueryHashV3(...args, BN254);
    const bls12381 = calculateQueryHashV3(...args, BLS12381);

    expect(bls12381).not.toBe(bn254);
    expect(bls12381).toBeLessThan(BLS12381.modulus);
    expect(calculateQueryHashV3(...args)).toBe(bn254);
  });
});

/**
 * The sponge carries no padding rule and no length encoding, exactly as
 * `SpongeHash` in `circuits/lib/utils/spongeHash.circom` does. On its own it
 * therefore cannot tell `[1, 2, 3]` from `[1, 2, 3, 0]`. These tests pin that
 * weakness as present on both curves, so nobody "fixes" it on the JS side alone
 * and silently diverges from the circuit, which would fail every proof.
 */
describe.each(curves)('%s sponge length ambiguity', (_name, curve) => {
  const hash = poseidonForCurve(curve).hash;

  it('absorbs trailing zeros, so inputs of different length collide', () => {
    const base = spongeHash(hash, [1n, 2n, 3n], FRAME_SIZE);

    expect(spongeHash(hash, [1n, 2n, 3n, 0n], FRAME_SIZE)).toBe(base);
    expect(spongeHash(hash, [1n, 2n, 3n, 0n, 0n, 0n], FRAME_SIZE)).toBe(base);
  });

  it('collides across a frame boundary, the chaining value being undomain-separated', () => {
    // A squeeze puts the digest in frame[0] with nothing marking it apart from a
    // message word, so absorbing a whole frame of zeros after it is a no-op.
    const firstFrame = Array.from({ length: FRAME_SIZE }, (_, i) => BigInt(i + 1));
    const base = spongeHash(hash, [...firstFrame, 0n], FRAME_SIZE);

    expect(spongeHash(hash, [...firstFrame, 0n, 0n, 0n, 0n, 0n], FRAME_SIZE)).toBe(base);
  });

  it('still separates inputs that differ in a nonzero element', () => {
    expect(spongeHash(hash, [1n, 2n, 3n, 1n], FRAME_SIZE)).not.toBe(
      spongeHash(hash, [1n, 2n, 3n], FRAME_SIZE)
    );
  });
});

/**
 * What keeps that weakness out of the query hash: the sponge never sees a
 * variable-length input, because the value array is padded to
 * `defaultValueArraySize` first, and the real length is bound separately through
 * `valueArraySize`. A refactor that moves the padding out of the hash, or drops
 * the length from the digest, fails here rather than in proof verification.
 */
describe.each(curves)('%s value-array padding', (_name, curve) => {
  it.each([0, 1, 5, 6, 7, 63, 64])('pads %i values before absorbing them', (n) => {
    const padded = prepareCircuitArrayValues(makeValues(n), defaultValueArraySize);
    expect(padded).toHaveLength(defaultValueArraySize);

    expect(calculateQueryHashV3(makeValues(n), schema, 2, 1, 0, n, 1, 1, '42', 0, curve)).toBe(
      calculateQueryHashV3(padded, schema, 2, 1, 0, n, 1, 1, '42', 0, curve)
    );
  });

  it('rejects more values than the circuit array holds', () => {
    const tooMany = makeValues(defaultValueArraySize + 1);
    expect(() => calculateQueryHashV3(tooMany, schema, 2, 1, 0, 65, 1, 1, '42', 0, curve)).toThrow(
      /bigger max expected size/
    );
  });

  it('binds the declared length, so the collision does not reach the query hash', () => {
    // The two value arrays the sponge cannot tell apart, declared honestly.
    const three = calculateQueryHashV3([1n, 2n, 3n], schema, 2, 1, 0, 3, 1, 1, '42', 0, curve);
    const four = calculateQueryHashV3([1n, 2n, 3n, 0n], schema, 2, 1, 0, 4, 1, 1, '42', 0, curve);

    expect(four).not.toBe(three);
  });

  it('treats a trailing zero as padding at the same declared length', () => {
    // Here they are one query written two ways: both pad to the same 64-element
    // array and declare the same real count, which is what the circuit sees.
    const withoutZero = calculateQueryHashV3(
      [1n, 2n, 3n],
      schema,
      2,
      1,
      0,
      3,
      1,
      1,
      '42',
      0,
      curve
    );
    const withZero = calculateQueryHashV3(
      [1n, 2n, 3n, 0n],
      schema,
      2,
      1,
      0,
      3,
      1,
      1,
      '42',
      0,
      curve
    );

    expect(withZero).toBe(withoutZero);
  });
});
