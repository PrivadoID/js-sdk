import { BN254, type Curve } from '@iden3/js-jwz';
import { BLS12381 } from '@iden3/js-jwz/bls12381';
import { CircuitId } from './models';

export { BN254, BLS12381 };
export type { Curve };

// Compare curves by `name`, never by identity: bundles hold private copies of the Curve class.
const circuitCurves: Readonly<Record<CircuitId, Curve>> = Object.freeze({
  [CircuitId.AuthV2]: BN254,
  [CircuitId.AuthV3]: BN254,
  [CircuitId.AuthV3_8_32]: BN254,
  [CircuitId.AuthV4]: BLS12381,
  [CircuitId.AuthV4_8_32]: BLS12381,
  [CircuitId.StateTransition]: BN254,
  [CircuitId.AtomicQueryMTPV2]: BN254,
  [CircuitId.AtomicQueryMTPV2OnChain]: BN254,
  [CircuitId.AtomicQuerySigV2]: BN254,
  [CircuitId.AtomicQuerySigV2OnChain]: BN254,
  [CircuitId.AtomicQueryV3]: BN254,
  [CircuitId.AtomicQueryV3OnChain]: BN254,
  [CircuitId.LinkedMultiQuery10]: BN254,
  [CircuitId.AtomicQueryV3Stable]: BN254,
  [CircuitId.AtomicQueryV3OnChainStable]: BN254,
  [CircuitId.LinkedMultiQueryStable]: BN254,
  [CircuitId.AtomicQueryV4]: BLS12381,
  [CircuitId.LinkedMultiQueryV2]: BLS12381
});

// Written as a literal on purpose: validator.ts imports this module, so deriving it from
// circuitValidator.subVersions would create an import cycle.
const subVersionCurves: Readonly<Record<string, Curve>> = Object.freeze({
  'credentialAtomicQueryV4-16-16-64': BLS12381,
  linkedMultiQuery3V2: BLS12381,
  linkedMultiQuery5V2: BLS12381,
  'credentialAtomicQueryV3-16-16-64': BN254,
  'credentialAtomicQueryV3OnChain-16-16-64-16-32': BN254,
  linkedMultiQuery3: BN254,
  linkedMultiQuery5: BN254
});

/**
 * Returns the curve a circuit (or one of its subversion target strings) is compiled over.
 *
 * @param circuitId - circuit id or subversion target circuit id
 * @returns the circuit's curve
 */
export const getCurveForCircuitId = (circuitId: string): Curve => {
  const curve =
    (Object.hasOwn(circuitCurves, circuitId) && circuitCurves[circuitId as CircuitId]) ||
    (Object.hasOwn(subVersionCurves, circuitId) && subVersionCurves[circuitId]);
  if (!curve) {
    throw new Error(`unknown circuit id ${circuitId}`);
  }
  return curve;
};
