import { describe, expect, it } from 'vitest';
import { DocumentLoader, Path } from '@iden3/js-jsonld-merklization';
import { PubSignalsVerifier, VerifyContext } from '../../src/proof/verifiers/pub-signals-verifier';
import { calculateQueryHashV3 } from '../../src/proof/verifiers/query-hash';
import { parseProofQueryMetadata } from '../../src/proof/common';
import { BLS12381, BN254, type Curve } from '../../src/circuits';
import { calculateCoreSchemaHash, ProofQuery } from '../../src/verifiable';
import { byteEncoder } from '../../src/utils';
import { IStateStorage } from '../../src/storage';

const CTX_URL = 'https://example.com/v4-query-hash-curve-v1.json-ld';

// A self-contained context so the test needs no network and no cached schema.
const CONTEXT = {
  '@context': {
    '@version': 1.1,
    '@protected': true,
    id: '@id',
    type: '@type',
    TestCredential: {
      '@id': 'urn:uuid:v4-query-hash-curve-credential',
      '@context': {
        '@version': 1.1,
        '@protected': true,
        id: '@id',
        type: '@type',
        'test-vocab': 'urn:uuid:v4-query-hash-curve-vocab#',
        birthday: {
          '@id': 'test-vocab:birthday',
          '@type': 'http://www.w3.org/2001/XMLSchema#integer'
        }
      }
    }
  }
};

const documentLoader = (async () => ({ document: CONTEXT })) as unknown as DocumentLoader;

const query: ProofQuery = {
  context: CTX_URL,
  type: 'TestCredential',
  credentialSubject: { birthday: { $eq: 19960424 } }
};

/**
 * Recomputes, for one curve, the query hashes the verifier compares the proof's
 * public signals against. Mirrors the loop in `linkedMultiQueryNVerify`.
 */
const expectedQueryHashes = async (queryCount: number, curve: Curve): Promise<bigint[]> => {
  const ldOpts = { documentLoader };
  const ldContextJSON = JSON.stringify(CONTEXT);
  const schemaId = await Path.getTypeIDFromContext(ldContextJSON, query.type ?? '', ldOpts);
  const schemaHash = calculateCoreSchemaHash(byteEncoder.encode(schemaId));
  const queriesMetadata = await parseProofQueryMetadata(
    query.type ?? '',
    ldContextJSON,
    query,
    ldOpts
  );
  const merklized = queriesMetadata[0]?.merklizedSchema ? 1 : 0;

  return Array.from({ length: queryCount }, (_, i) => {
    const queryMeta = queriesMetadata[i];
    const values = queryMeta?.values ?? [];
    return calculateQueryHashV3(
      values,
      schemaHash,
      queryMeta?.slotIndex ?? 0,
      queryMeta?.operator ?? 0,
      queryMeta?.claimPathKey.toString() ?? 0,
      values.length,
      merklized,
      0,
      0,
      0,
      curve
    );
  });
};

const pubSignals = (queryHashes: bigint[]): string[] => [
  '1', // linkID
  '0', // merklized
  ...queryHashes.map(() => '0'), // operatorOutput
  ...queryHashes.map((h) => h.toString())
];

const verifier = new PubSignalsVerifier(documentLoader, {} as unknown as IStateStorage);

const verify = (circuitId: string, queryHashes: bigint[]) =>
  verifier.verify(circuitId, {
    query,
    pubSignals: pubSignals(queryHashes)
  } as unknown as VerifyContext);

describe('linked multi query hash curve', () => {
  it('computes a different query hash on each curve', async () => {
    const [bn254] = await expectedQueryHashes(1, BN254);
    const [bls12381] = await expectedQueryHashes(1, BLS12381);
    expect(bn254).not.toBe(bls12381);
    expect(bls12381).toBeLessThan(BLS12381.modulus);
  });

  it.each([
    ['linkedMultiQuery3V2', 3],
    ['linkedMultiQuery5V2', 5],
    ['linkedMultiQueryV2', 10]
  ])('%s compares against the bls12381 query hash', async (circuitId, n) => {
    await expect(verify(circuitId, await expectedQueryHashes(n, BLS12381))).resolves.toBeDefined();
    await expect(verify(circuitId, await expectedQueryHashes(n, BN254))).rejects.toThrow(
      'query hashes do not match'
    );
  });

  it.each([
    ['linkedMultiQuery3', 3],
    ['linkedMultiQuery5', 5],
    ['linkedMultiQuery10', 10]
  ])('%s still compares against the bn254 query hash', async (circuitId, n) => {
    await expect(verify(circuitId, await expectedQueryHashes(n, BN254))).resolves.toBeDefined();
    await expect(verify(circuitId, await expectedQueryHashes(n, BLS12381))).rejects.toThrow(
      'query hashes do not match'
    );
  });
});
