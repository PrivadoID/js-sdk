import { describe, expect, it, vi } from 'vitest';
import { Hash } from '@iden3/js-merkletree';
import { readFileSync } from 'fs';
import path from 'path';
import {
  AtomicQueryV3OnChainPubSignals,
  AuthV2PubSignals,
  AuthV3PubSignals,
  BLS12381,
  BN254,
  CircuitId
} from '../../src';
import { byteEncoder } from '../../src/utils';
import { getUnmarshallerForCircuitId } from '../../src/circuits/validator';

const authV4PublicFixture: string[] = JSON.parse(
  readFileSync(path.join(__dirname, 'testdata/v4/authV4/public.json'), 'utf8')
);
const onChainPublicFixture: string[] = JSON.parse(
  readFileSync(
    path.join(__dirname, 'testdata/v4/credentialAtomicQueryV4OnChain-16-16-64-16-32/public.json'),
    'utf8'
  )
);
const userIdStr = authV4PublicFixture[0];
const ABOVE_BN254 = (BLS12381.modulus - 1n).toString();
const enc = (signals: string[]) => byteEncoder.encode(JSON.stringify(signals));

describe('public signals unmarshallers and the curve', () => {
  it('unmarshals a GIST root above the BN254 modulus when given the bls12381 curve', () => {
    const s = new AuthV2PubSignals({ curve: BLS12381 }).pubSignalsUnmarshal(
      enc([userIdStr, '12345', ABOVE_BN254])
    );
    expect(s.GISTRoot.bigInt().toString()).toBe(ABOVE_BN254);
  });

  it('rejects that same signal under the default bn254 curve', () => {
    expect(() =>
      new AuthV2PubSignals().pubSignalsUnmarshal(enc([userIdStr, '12345', ABOVE_BN254]))
    ).toThrow(/finite field/);
    expect(() =>
      new AuthV3PubSignals({ curve: BN254 }).pubSignalsUnmarshal(
        enc([userIdStr, '12345', ABOVE_BN254])
      )
    ).toThrow(/finite field/);
  });

  it('unmarshals the reference authV4 public signals', () => {
    const s = new AuthV2PubSignals({ curve: BLS12381 }).pubSignalsUnmarshal(
      enc(authV4PublicFixture)
    );
    expect(s.challenge).toBe(12345n);
  });

  it('AtomicQueryV3OnChainPubSignals parses states on the curve it is given', () => {
    // the issuer state of this reference proof is above the BN254 modulus
    const signals = enc(onChainPublicFixture);
    expect(BigInt(onChainPublicFixture[2])).toBeGreaterThan(BN254.modulus);

    const s = new AtomicQueryV3OnChainPubSignals({ curve: BLS12381 }).pubSignalsUnmarshal(signals);
    expect(s.issuerState.bigInt().toString()).toBe(onChainPublicFixture[2]);
    expect(s.gistRoot.bigInt().toString()).toBe(onChainPublicFixture[9]);
    expect(s.issuerClaimNonRevState.bigInt().toString()).toBe(onChainPublicFixture[11]);

    expect(() => new AtomicQueryV3OnChainPubSignals().pubSignalsUnmarshal(signals)).toThrow(
      /finite field/
    );
  });

  it('the registry gives both V4 on-chain circuits an unmarshaller on bls12381', () => {
    for (const id of [
      CircuitId.AtomicQueryV4OnChain,
      'credentialAtomicQueryV4OnChain-16-16-64-16-32' as CircuitId
    ]) {
      const { unmarshaller: Unmarshaller, opts } = getUnmarshallerForCircuitId(id) ?? {};
      expect(Unmarshaller).toBe(AtomicQueryV3OnChainPubSignals);
      const s = new AtomicQueryV3OnChainPubSignals(opts).pubSignalsUnmarshal(
        enc(onChainPublicFixture)
      );
      expect(s.issuerState.bigInt().toString()).toBe(onChainPublicFixture[2]);
    }
  });

  it('getUnmarshallerForCircuitId carries the circuit curve to Hash.fromString', () => {
    const spy = vi.spyOn(Hash, 'fromString');
    try {
      const found = getUnmarshallerForCircuitId(CircuitId.AuthV4);
      expect(found?.opts?.curve?.name).toBe('bls12381');
      const s = new found!.unmarshaller(found!.opts).pubSignalsUnmarshal(
        enc([userIdStr, '12345', ABOVE_BN254])
      ) as AuthV2PubSignals;
      expect(s.GISTRoot.bigInt().toString()).toBe(ABOVE_BN254);
      expect(spy.mock.calls.at(-1)?.[1]?.name).toBe('bls12381');

      const v2 = getUnmarshallerForCircuitId(CircuitId.AuthV2);
      expect(v2?.opts?.curve?.name).toBe('bn254');
    } finally {
      spy.mockRestore();
    }
  });
});
