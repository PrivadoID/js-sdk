import { ProofData } from '@iden3/js-jwz';
import { ethers } from 'ethers';

export const packZkpProof = (inputs: string[], a: string[], b: string[][], c: string[]): string => {
  return new ethers.AbiCoder().encode(
    ['uint256[] inputs', 'uint256[2]', 'uint256[2][2]', 'uint256[2]'],
    [inputs, a, b, c]
  );
};

/** Packs a BLS12-381 proof as the `bytes` that `CredentialAtomicQueryV4Validator` decodes. */
export const packZkpProofBls = (
  inputs: string[],
  a: string[],
  b: string[],
  c: string[]
): string => {
  return new ethers.AbiCoder().encode(
    ['uint256[] inputs', 'uint256[4]', 'uint256[8]', 'uint256[4]'],
    [inputs, a, b, c]
  );
};

export const prepareZkpProof = (proof: ProofData): { a: string[]; b: string[][]; c: string[] } => {
  return {
    a: proof.pi_a.slice(0, 2),
    b: [
      [proof.pi_b[0][1], proof.pi_b[0][0]],
      [proof.pi_b[1][1], proof.pi_b[1][0]]
    ],
    c: proof.pi_c.slice(0, 2)
  };
};

/**
 * Encodes a snarkjs BLS12-381 Groth16 proof as the words the BLS12-381 contracts take.
 *
 * EIP-2537 reads a base field element as two words (64 bytes big endian), so a G1 point is 4
 * words and a G2 point is 8. Unlike {@link prepareZkpProof}, the G2 coefficients are NOT swapped:
 * each keeps snarkjs's (c0, c1) order. Swapping them yields a proof the verifier rejects with no
 * other symptom.
 */
export const prepareZkpProofBls = (proof: ProofData): { a: string[]; b: string[]; c: string[] } => {
  const toWords = (element: string): string[] => {
    const word = ethers.toBeHex(BigInt(element), 64);
    return [ethers.dataSlice(word, 0, 32), ethers.dataSlice(word, 32)];
  };
  return {
    a: proof.pi_a.slice(0, 2).flatMap(toWords),
    b: proof.pi_b.slice(0, 2).flat().flatMap(toWords),
    c: proof.pi_c.slice(0, 2).flatMap(toWords)
  };
};
