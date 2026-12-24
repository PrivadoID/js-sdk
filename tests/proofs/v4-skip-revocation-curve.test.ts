import { describe, expect, it } from 'vitest';
import { Claim, DID } from '@iden3/js-iden3-core';
import { Proof, ZERO_HASH } from '@iden3/js-merkletree';
import { BLS12381, BN254, CircuitId, Operators, Query, type Curve } from '../../src/circuits';
import { InputGenerator } from '../../src/proof/provers/inputs-generator';
import { poseidonForCurve } from '../../src/kms';
import { byteDecoder } from '../../src';

/**
 * When a query sets `skipClaimRevocationCheck`, `proof-service` hands the input
 * generator `revStatus: undefined` and `toClaimNonRevStatus` builds an empty
 * tree state from `poseidon.hash([0, 0, 0])`. That hash has to be computed in the
 * field of the circuit it is fed to: on the wrong curve it is still a plausible
 * field element, so nothing throws and the proof is simply wrong.
 */
const emptyTreeState = (curve: Curve): string =>
  poseidonForCurve(curve).hash([0n, 0n, 0n]).toString();

const generator = new InputGenerator(undefined as never, undefined as never, undefined as never);
const issuer = 'did:iden3:polygon:amoy:x6x5sor7zpxsu478u36QvEgaRUfPjmzqFo5PHHzbM';

// a bare MTP proof, enough for the claim to have a proof type and no wallet access
const smtProof = {
  mtp: new Proof(),
  issuerData: {
    state: {
      value: ZERO_HASH,
      claimsTreeRoot: ZERO_HASH,
      revocationTreeRoot: ZERO_HASH,
      rootOfRoots: ZERO_HASH
    }
  }
};

const skipRevocationCtx = (circuitId: CircuitId) => {
  const query = new Query();
  query.slotIndex = 2;
  query.operator = Operators.EQ;
  query.values = [1n];

  return {
    preparedCredential: {
      credential: {
        issuer,
        getIden3SparseMerkleTreeProof: () => smtProof,
        getBJJSignature2021Proof: () => undefined
      },
      credentialCoreClaim: new Claim(),
      // what proof-service passes when the query skips the revocation check
      revStatus: undefined
    },
    identifier: DID.parse(issuer),
    proofReq: {
      id: 1,
      circuitId,
      query: { skipClaimRevocationCheck: true, type: 'T', context: 'c' }
    },
    params: { skipRevocation: true, authProfileNonce: 0, credentialSubjectProfileNonce: 0 },
    circuitQueries: [query]
  } as unknown as Parameters<InputGenerator['generateInputs']>[0];
};

const nonRevState = async (circuitId: CircuitId): Promise<string> => {
  const { inputs } = await generator.generateInputs(skipRevocationCtx(circuitId));
  return JSON.parse(byteDecoder.decode(inputs)).issuerClaimNonRevState;
};

describe('skip-revocation empty tree state curve', () => {
  it('is not the same value on the two curves', () => {
    expect(emptyTreeState(BN254)).not.toBe(emptyTreeState(BLS12381));
  });

  it('credentialAtomicQueryV4 computes it on bls12381', async () => {
    expect(await nonRevState(CircuitId.AtomicQueryV4)).toBe(emptyTreeState(BLS12381));
  });

  it('credentialAtomicQueryV3 still computes it on bn254', async () => {
    expect(await nonRevState(CircuitId.AtomicQueryV3)).toBe(emptyTreeState(BN254));
  });

  it('credentialAtomicQueryV3Stable still computes it on bn254', async () => {
    expect(await nonRevState(CircuitId.AtomicQueryV3Stable)).toBe(emptyTreeState(BN254));
  });
});
