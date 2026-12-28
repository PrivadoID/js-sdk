import { describe, expect, it } from 'vitest';
import { ethers } from 'ethers';
import type { ProofData } from '@iden3/js-jwz';
import { prepareZkpProof, prepareZkpProofBls } from '../../src/storage/blockchain/common';

const word = (n: bigint) => ethers.toBeHex(n, 32);

describe('prepareZkpProofBls', () => {
  // a coordinate above 2^256 only fits EIP-2537's two-word encoding: its high word is non-zero
  const big = (1n << 300n) + 5n;
  const proof: ProofData = {
    pi_a: ['1', '2', '1'],
    pi_b: [
      ['3', big.toString()],
      ['5', '6'],
      ['1', '0']
    ],
    pi_c: ['7', '8', '1'],
    protocol: 'groth16'
  };

  it('writes a base field element as two words, high word first, dropping the z coordinate', () => {
    const { a, b, c } = prepareZkpProofBls(proof);
    expect(a).toEqual([word(0n), word(1n), word(0n), word(2n)]);
    expect(c).toEqual([word(0n), word(7n), word(0n), word(8n)]);
    expect(b).toHaveLength(8);
    expect(b[2]).toBe(word(big >> 256n));
    expect(b[3]).toBe(word(big & ((1n << 256n) - 1n)));
  });

  it('keeps the G2 coefficients in snarkjs order, where BN254 swaps them', () => {
    // pi_b[0] = [c0, c1] = [3, big]. EIP-2537 wants c0 first; the BN254 verifier wants c1 first.
    const { b } = prepareZkpProofBls(proof);
    expect(b.slice(0, 2)).toEqual([word(0n), word(3n)]);
    expect(b.slice(4, 8)).toEqual([word(0n), word(5n), word(0n), word(6n)]);

    expect(prepareZkpProof(proof).b[0]).toEqual([big.toString(), '3']);
  });
});
