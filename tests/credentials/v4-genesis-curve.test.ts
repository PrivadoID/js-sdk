import { describe, expect, it } from 'vitest';
import { buildDIDType, DID, Id } from '@iden3/js-iden3-core';
import { BLS12381, BN254 } from '../../src/circuits';
import { getIsGenesisStateById } from '../../src';
import { isGenesisStateId } from '../../src/credentials/status/reverse-sparse-merkle-tree';

describe('field-aware genesis state checks', () => {
  it('accepts a bls12381 genesis state above the bn254 modulus only with that curve', () => {
    const did = DID.parse('did:iden3:polygon:amoy:x7Z95VkUuyo6mqraJw2VGwCfqTzdqhM1RVjRHzcpK');
    const { method, blockchain, networkId } = DID.decodePartsFromId(DID.idFromDID(did));
    const type = buildDIDType(method, blockchain, networkId);
    const state = BN254.modulus + 12345n;
    const id = Id.idGenesisFromIdenState(type, state, BLS12381.modulus);

    expect(getIsGenesisStateById(id, state, BLS12381)).toBe(true);
    expect(isGenesisStateId(id.bigInt(), state, type, BLS12381)).toBe(true);
    expect(() => getIsGenesisStateById(id, state)).toThrow();
    expect(() => isGenesisStateId(id.bigInt(), state, type)).toThrow();
  });
});
