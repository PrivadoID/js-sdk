import { DID, Id, SchemaHash } from '@iden3/js-iden3-core';
import { DocumentLoader, Path } from '@iden3/js-jsonld-merklization';
import { describe, expect, it } from 'vitest';
import {
  byteEncoder,
  calculateCoreSchemaHash,
  CircuitId,
  IStateStorage,
  Operators,
  parseQueryMetadata,
  ProofQuery,
  PubSignalsVerifier
} from '../../src';

const FIELD_PRIME = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const MAX_VALUES = 64;
const REQUEST_ID = 23n;

const contextUrl = 'https://example.com/test-schema.jsonld';
const credentialType = 'TestCredential';
const ldContext = {
  '@context': [
    {
      '@version': 1.1,
      '@protected': true,
      id: '@id',
      type: '@type',
      [credentialType]: {
        '@id': 'https://example.com/test-schema.jsonld#TestCredential',
        '@context': {
          '@version': 1.1,
          '@protected': true,
          id: '@id',
          type: '@type',
          xsd: 'http://www.w3.org/2001/XMLSchema#',
          countryCode: {
            '@id': 'https://example.com/vocab#countryCode',
            '@type': 'xsd:integer'
          }
        }
      }
    }
  ]
};
const documentLoader = (async () => ({
  document: ldContext,
  documentUrl: contextUrl
})) as unknown as DocumentLoader;

const userId =
  Id.fromBigInt(23148936466334350744548790012294489365207440754509988986684797708370051073n);
const issuerId =
  Id.fromBigInt(21933750065545691586450392143787330185992517860945727248803138245838110721n);

// every state is known and is the latest one
const stateStorage = {
  getStateInfoByIdAndState: async (id: bigint, state: bigint) => ({
    id,
    state,
    replacedByState: 0n,
    createdAtTimestamp: 1n,
    replacedAtTimestamp: 0n,
    createdAtBlock: 1n,
    replacedAtBlock: 0n
  })
} as unknown as IStateStorage;

// Verifies AtomicQueryV3 public signals which match the query in everything
// except, possibly, the value array size.
const verify = async (
  operator: Operators,
  operatorName: string,
  operatorValue: unknown,
  proofValues: bigint[],
  valueArraySize: bigint
) => {
  const query: ProofQuery = {
    allowedIssuers: ['*'],
    context: contextUrl,
    type: credentialType,
    credentialSubject: { countryCode: { [operatorName]: operatorValue } }
  };

  const { claimPathKey } = await parseQueryMetadata(
    { fieldName: 'credentialSubject.countryCode', operator, operatorValue },
    JSON.stringify(ldContext),
    credentialType,
    { documentLoader }
  );
  const typeId = await Path.getTypeIDFromContext(JSON.stringify(ldContext), credentialType, {
    documentLoader
  });
  const schemaHash: SchemaHash = calculateCoreSchemaHash(byteEncoder.encode(typeId));
  const state = 2943483356559152311923412925436024635269538717812859789851139200242297094n;

  const pubSignals = [
    1n, // merklized
    userId.bigInt(),
    state, // issuerState
    0n, // linkID
    0n, // nullifier
    0n, // operatorOutput
    1n, // proofType
    REQUEST_ID,
    issuerId.bigInt(),
    1n, // isRevocationChecked
    state, // issuerClaimNonRevState
    BigInt(Math.floor(Date.now() / 1000)), // timestamp
    schemaHash.bigInt(),
    claimPathKey,
    0n, // slotIndex
    BigInt(operator),
    ...proofValues,
    ...new Array<bigint>(MAX_VALUES - proofValues.length).fill(0n),
    valueArraySize,
    0n, // verifierID
    0n // nullifierSessionID
  ].map(String);

  return new PubSignalsVerifier(documentLoader, stateStorage).verify(CircuitId.AtomicQueryV3, {
    pubSignals,
    query,
    sender: DID.parseFromId(userId).string(),
    challenge: REQUEST_ID
  });
};

describe('AtomicQueryV3 public signals: value array size', () => {
  it.each([
    [Operators.EQ, '$eq', 5, [5n]],
    [Operators.NE, '$ne', 5, [5n]],
    [Operators.IN, '$in', [5, 6], [5n, 6n]],
    [Operators.NIN, '$nin', [5, 6], [5n, 6n]],
    // a zero in the list is still a value, not padding
    [Operators.NIN, '$nin', [5, 0], [5n, 0n]],
    [Operators.BETWEEN, '$between', [5, 6], [5n, 6n]],
    [Operators.EXISTS, '$exists', true, [1n]],
    [Operators.EXISTS, '$exists', false, [0n]]
  ])('accepts the size of the query (%s %s %j)', async (operator, name, value, proofValues) => {
    await expect(
      verify(operator, name, value, proofValues, BigInt(proofValues.length))
    ).resolves.toBeDefined();
  });

  it.each([
    ['smaller than the query', Operators.NIN, '$nin', 1n],
    ['larger than the query', Operators.IN, '$in', 3n],
    ['maximum', Operators.IN, '$in', 64n],
    ['zero', Operators.NIN, '$nin', 0n],
    ['the largest field element', Operators.NIN, '$nin', FIELD_PRIME - 1n],
    ['not reduced modulo the field', Operators.NIN, '$nin', FIELD_PRIME + 2n]
  ])('rejects a size that is %s', async (_, operator, name, size) => {
    await expect(verify(operator, name, [5, 6], [5n, 6n], size)).rejects.toThrow(
      'value array size that was used is not equal to requested in query'
    );
  });

  it('rejects a smaller size when the last value is zero', async () => {
    await expect(verify(Operators.NIN, '$nin', [5, 0], [5n, 0n], 1n)).rejects.toThrow(
      'value array size that was used is not equal to requested in query'
    );
  });
});
