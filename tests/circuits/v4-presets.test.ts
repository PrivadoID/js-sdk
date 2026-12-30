import { readFileSync } from 'fs';
import path from 'path';
import { describe, expect, it, vi } from 'vitest';
import { Hash } from '@iden3/js-merkletree';
import {
  AtomicQueryV3Inputs,
  AtomicQueryV3OnChainInputs,
  AtomicQueryV3PubSignals,
  AtomicQueryV4Inputs,
  AtomicQueryV4OnChainInputs,
  AtomicQueryV4PubSignals,
  AuthV3Inputs,
  AuthV4Inputs,
  AuthV4PubSignals,
  AuthV4_8_32Inputs,
  BLS12381,
  BN254,
  LinkedMultiQueryInputs,
  LinkedMultiQueryPubSignals,
  LinkedMultiQueryV2Inputs,
  LinkedMultiQueryV2PubSignals,
  StateTransitionInputs,
  StateTransitionPubSignals,
  StateTransitionV4Inputs,
  StateTransitionV4PubSignals
} from '../../src';
import { byteEncoder } from '../../src/utils';

const readV4Fixture = (dir: string, file: string): string[] =>
  JSON.parse(readFileSync(path.join(__dirname, 'testdata/v4', dir, file), 'utf8'));

const ABOVE_BN254 = (BLS12381.modulus - 1n).toString();
const enc = (signals: string[]) => byteEncoder.encode(JSON.stringify(signals));

describe('v4 curve presets', () => {
  it('presets bls12381 on the V4 input classes, and leaves the V3 ones on bn254', () => {
    expect(new AuthV4Inputs().curve.name).toBe('bls12381');
    expect(new AuthV4_8_32Inputs().curve.name).toBe('bls12381');
    expect(new AtomicQueryV4Inputs().curve.name).toBe('bls12381');
    expect(new AtomicQueryV4OnChainInputs().curve.name).toBe('bls12381');

    // the preset is the point: the V3 classes these extend still default to bn254, so a
    // consumer who reaches for the V3 class on a V4 circuit silently marshals in the wrong
    // field. That is the mistake these subclasses exist to remove.
    expect(new AuthV3Inputs().curve.name).toBe('bn254');
    expect(new AtomicQueryV3Inputs().curve.name).toBe('bn254');
    expect(new AtomicQueryV3OnChainInputs().curve.name).toBe('bn254');
  });

  // TypeScript field initializers in a subclass run only after the base constructor has
  // returned. These two classes take constructor arguments, so this pins that the preset
  // survives them: were any base constructor to read `this.curve`, it would see BN254.
  it('keeps the preset when the base constructor takes arguments', () => {
    const auth = new AuthV4Inputs({ mtLevel: 8, mtLevelOnChain: 32 });
    expect(auth.curve.name).toBe('bls12381');
    expect(auth.getMTLevel()).toBe(8);
    expect(auth.getMTLevelOnChain()).toBe(32);

    const query = new AtomicQueryV4Inputs({ mtLevel: 16, mtLevelClaim: 16 });
    expect(query.curve.name).toBe('bls12381');
    expect(query.getMTLevel()).toBe(16);
    expect(query.getMTLevelsClaim()).toBe(16);

    const onChain = new AtomicQueryV4OnChainInputs({
      mtLevel: 16,
      mtLevelClaim: 16,
      mtLevelOnChain: 32
    });
    expect(onChain.curve.name).toBe('bls12381');
    expect(onChain.getMTLevelOnChain()).toBe(32);
  });

  it('AuthV4_8_32Inputs presets the depths authV4-8-32 is compiled with', () => {
    const inputs = new AuthV4_8_32Inputs();
    expect(inputs.getMTLevel()).toBe(8);
    expect(inputs.getMTLevelOnChain()).toBe(32);
    // and plain AuthV4Inputs keeps the circuit defaults of authV4, 40 and 64
    expect(new AuthV4Inputs().getMTLevel()).toBe(40);
    expect(new AuthV4Inputs().getMTLevelOnChain()).toBe(64);
  });

  it('AuthV4PubSignals reads a GIST root that only exists in the bls12381 field', () => {
    const userIdStr = readV4Fixture('authV4', 'public.json')[0];
    const signals = enc([userIdStr, '12345', ABOVE_BN254]);

    expect(new AuthV4PubSignals().pubSignalsUnmarshal(signals).GISTRoot.bigInt().toString()).toBe(
      ABOVE_BN254
    );
    // an explicit curve still wins over the preset, so the class is not a one-way door
    expect(() => new AuthV4PubSignals({ curve: BN254 }).pubSignalsUnmarshal(signals)).toThrow(
      /finite field/
    );
  });

  it('AtomicQueryV4PubSignals carries bls12381 into every Hash parse', () => {
    const spy = vi.spyOn(Hash, 'fromString');
    try {
      const signals = enc(readV4Fixture('credentialAtomicQueryV4-16-16-64', 'public.json'));
      new AtomicQueryV4PubSignals({ mtLevel: 16, mtLevelClaim: 16 }).pubSignalsUnmarshal(signals);
      expect(spy.mock.calls.length).toBeGreaterThan(0);
      for (const call of spy.mock.calls) {
        expect(call[1]?.name).toBe('bls12381');
      }

      // and the preset is doing real work, not decoration: the issuer state in this
      // reference fixture is above the BN254 modulus, so the V3 class rejects the very same
      // signals outright
      expect(() =>
        new AtomicQueryV3PubSignals({ mtLevel: 16, mtLevelClaim: 16 }).pubSignalsUnmarshal(signals)
      ).toThrow(/bn254 finite field/);
    } finally {
      spy.mockRestore();
    }
  });

  it('presets bls12381 on stateTransitionV4 and leaves stateTransition on bn254', () => {
    expect(new StateTransitionV4Inputs().curve.name).toBe('bls12381');
    expect(new StateTransitionInputs().curve.name).toBe('bn254');
    expect(new StateTransitionV4Inputs()).toBeInstanceOf(StateTransitionInputs);
  });

  // The case the BN254 default gets wrong. A BLS12-381 state is above the BN254 modulus
  // about 58% of the time, so this builds one that is, on purpose.
  it('StateTransitionV4PubSignals reads states that only exist in the bls12381 field', () => {
    const userId = readV4Fixture('authV4', 'public.json')[0];
    const oldState = (BN254.modulus + 1n).toString();
    const newState = (BLS12381.modulus - 1n).toString();
    expect(BigInt(newState)).toBeGreaterThan(BN254.modulus);
    const signals = enc([userId, oldState, newState, '0']);

    const s = new StateTransitionV4PubSignals().pubSignalsUnmarshal(signals);
    expect(s.oldUserState.bigInt().toString()).toBe(oldState);
    expect(s.newUserState.bigInt().toString()).toBe(newState);
    expect(s.isOldStateGenesis).toBe(false);
    expect(s.userId.bigInt().toString()).toBe(userId);

    // the V3 shape rejects the same signals, which is the false rejection this fixes
    expect(() => new StateTransitionPubSignals().pubSignalsUnmarshal(signals)).toThrow(
      /finite field/
    );
    // an explicit curve still wins over the preset
    expect(() =>
      new StateTransitionV4PubSignals({ curve: BN254 }).pubSignalsUnmarshal(signals)
    ).toThrow(/finite field/);
    // and a BN254 state still round-trips on the default class
    const bn = enc([userId, '1', '2', '1']);
    expect(new StateTransitionPubSignals().pubSignalsUnmarshal(bn).isOldStateGenesis).toBe(true);
  });

  // These two have nothing to preset: see the comment on LinkedMultiQueryV2Inputs in
  // src/circuits/v4.ts. The test records that they are real subclasses of the V3 shapes and
  // pass their one argument through, so nothing is lost by reaching for the V4 name.
  it('the linkedMultiQueryV2 classes are the V3 shapes under a V4 name', () => {
    expect(new LinkedMultiQueryV2Inputs(3)).toBeInstanceOf(LinkedMultiQueryInputs);
    expect(new LinkedMultiQueryV2Inputs(3).queryCount).toBe(3);
    expect(new LinkedMultiQueryV2PubSignals(5)).toBeInstanceOf(LinkedMultiQueryPubSignals);
    expect(new LinkedMultiQueryV2PubSignals(5).queryCount).toBe(5);
    expect(new LinkedMultiQueryV2PubSignals().queryCount).toBe(10);
  });
});
