import { describe, expect, it } from 'vitest';
import { Claim, DID } from '@iden3/js-iden3-core';
import { CircuitId } from '../../src/circuits';
import { getCurveForCircuitId } from '../../src/circuits/curves';
import { Operators, Query } from '../../src/circuits';
import { InputGenerator } from '../../src/proof/provers/inputs-generator';

const generator = new InputGenerator(undefined as never, undefined as never, undefined as never);

const issuer = 'did:iden3:polygon:amoy:x6x5sor7zpxsu478u36QvEgaRUfPjmzqFo5PHHzbM';

// minimal credential: no MTP and no signature proof, so claim data needs no wallet access
const makeCtx = (
  circuitId: CircuitId,
  queryCount: number
): Parameters<InputGenerator['generateInputs']>[0] => {
  const circuitQueries = Array.from({ length: queryCount }, () => {
    const q = new Query();
    q.slotIndex = 2;
    q.operator = Operators.EQ;
    q.values = [1n];
    return q;
  });
  return {
    preparedCredential: {
      credential: {
        issuer,
        getIden3SparseMerkleTreeProof: () => undefined,
        getBJJSignature2021Proof: () => undefined
      },
      credentialCoreClaim: new Claim()
    } as never,
    identifier: DID.parse(issuer),
    proofReq: { id: 1, circuitId } as never,
    params: {} as never,
    circuitQueries
  };
};

describe('linkedMultiQuery family routing', () => {
  it.each([
    [3, 'linkedMultiQuery3V2'],
    [5, 'linkedMultiQuery5V2'],
    [8, 'linkedMultiQueryV2']
  ])('routes a %i-query linkedMultiQueryV2 request to %s', async (n, expected) => {
    const { metadata } = await generator.generateInputs(makeCtx(CircuitId.LinkedMultiQueryV2, n));
    expect(metadata?.targetCircuitId).toBe(expected);
    expect(getCurveForCircuitId(String(metadata?.targetCircuitId)).name).toBe('bls12381');
  });

  it('still routes a 3-query linkedMultiQuery request to the bn254 circuit', async () => {
    const { metadata } = await generator.generateInputs(
      makeCtx(CircuitId.LinkedMultiQueryStable, 3)
    );
    expect(metadata?.targetCircuitId).toBe('linkedMultiQuery3');
  });

  it('dispatches input generation for every in-scope V4 circuit', async () => {
    for (const id of [
      CircuitId.AuthV4,
      CircuitId.AuthV4_8_32,
      CircuitId.AtomicQueryV4,
      CircuitId.LinkedMultiQueryV2
    ]) {
      let message = '';
      try {
        await generator.generateInputs(makeCtx(id, 1));
      } catch (e) {
        message = (e as Error).message;
      }
      expect(message).not.toMatch(/inputs generator for .* not found/);
    }
  });
});
