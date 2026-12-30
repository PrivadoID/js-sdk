import { describe, expect, it } from 'vitest';
import { PubSignalsVerifier, VerifyContext } from '../../src/proof/verifiers/pub-signals-verifier';
import { DocumentLoader } from '@iden3/js-jsonld-merklization';
import { IStateStorage } from '../../src/storage';

const IDS = [
  'authV4',
  'authV4-8-32',
  'credentialAtomicQueryV4',
  'credentialAtomicQueryV4-16-16-64',
  'linkedMultiQueryV2',
  'linkedMultiQuery3V2',
  'linkedMultiQuery5V2'
];

describe('PubSignalsVerifier V4 dispatch', () => {
  const verifier = new PubSignalsVerifier(
    (async () => ({ document: {} })) as unknown as DocumentLoader,
    {} as unknown as IStateStorage
  );
  const ctx = { pubSignals: [] } as unknown as VerifyContext;

  it.each(IDS)('resolves a verifier for %s', async (id) => {
    let message = '';
    try {
      await verifier.verify(id, ctx);
    } catch (e) {
      message = (e as Error).message;
    }
    // only dispatch is under test; any other failure is irrelevant here
    expect(message).not.toMatch(/not found/);
  });
});
