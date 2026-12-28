import { describe, expect, it } from 'vitest';
import { CircuitId } from '../../src/circuits/models';
import { getCurveForCircuitId } from '../../src/circuits/curves';

describe('getCurveForCircuitId', () => {
  it('maps every CircuitId to a curve', () => {
    for (const id of Object.values(CircuitId)) {
      expect(getCurveForCircuitId(id).name).toMatch(/^(bn254|bls12381)$/);
    }
  });

  it('maps the V4 ids to bls12381', () => {
    for (const id of [
      CircuitId.AuthV4,
      CircuitId.AuthV4_8_32,
      CircuitId.AtomicQueryV4,
      CircuitId.AtomicQueryV4OnChain,
      CircuitId.LinkedMultiQueryV2,
      CircuitId.StateTransitionV4
    ]) {
      expect(getCurveForCircuitId(id).name).toBe('bls12381');
    }
  });

  it('maps subversion target strings to bls12381', () => {
    for (const id of [
      'credentialAtomicQueryV4-16-16-64',
      'credentialAtomicQueryV4OnChain-16-16-64-16-32',
      'linkedMultiQuery3V2',
      'linkedMultiQuery5V2'
    ]) {
      expect(getCurveForCircuitId(id).name).toBe('bls12381');
    }
  });

  it('leaves every pre-existing id on bn254', () => {
    for (const id of [
      CircuitId.AuthV2,
      CircuitId.AuthV3,
      CircuitId.AuthV3_8_32,
      CircuitId.StateTransition,
      CircuitId.AtomicQueryMTPV2,
      CircuitId.AtomicQueryMTPV2OnChain,
      CircuitId.AtomicQuerySigV2,
      CircuitId.AtomicQuerySigV2OnChain,
      CircuitId.AtomicQueryV3,
      CircuitId.AtomicQueryV3OnChain,
      CircuitId.AtomicQueryV3Stable,
      CircuitId.AtomicQueryV3OnChainStable,
      CircuitId.LinkedMultiQuery10,
      CircuitId.LinkedMultiQueryStable
    ]) {
      expect(getCurveForCircuitId(id).name).toBe('bn254');
    }
  });

  it('maps pre-existing subversion target strings to bn254', () => {
    for (const id of [
      'credentialAtomicQueryV3-16-16-64',
      'credentialAtomicQueryV3OnChain-16-16-64-16-32',
      'linkedMultiQuery3',
      'linkedMultiQuery5'
    ]) {
      expect(getCurveForCircuitId(id).name).toBe('bn254');
    }
  });

  it('throws on an unknown circuit id', () => {
    expect(() => getCurveForCircuitId('nope')).toThrow();
  });
});
