import { AuthV2PubSignals } from './auth-v2';
import { AuthV3Inputs } from './auth-v3';
import { AtomicQueryV3Inputs, AtomicQueryV3PubSignals } from './atomic-query-v3';
import { AtomicQueryV3OnChainInputs } from './atomic-query-v3-on-chain';
import { StateTransitionInputs, StateTransitionPubSignals } from './state-transition';
import { LinkedMultiQueryInputs, LinkedMultiQueryPubSignals } from './linked-multi-query';
import { BLS12381, type Curve } from './curves';

/**
 * The V4 circuits: BLS12-381 presets of their V3 counterparts.
 *
 * A V4 circuit takes exactly the inputs its V3 counterpart takes — the same fields, in the
 * same order — and differs only in the scalar field it is compiled over. These classes
 * therefore carry no marshalling of their own: each one presets `curve` (and, where the
 * circuit fixes them, the tree depths) and inherits the rest. Duplicating the V3 input or
 * public-signal classes was considered and rejected; the curve is the whole difference.
 *
 * What they buy is the default. `curve` is a public mutable field that starts at BN254, so
 * a consumer hand-building V4 inputs who forgets to set it gets BN254 marshalling with no
 * error — the proof simply never verifies. Reaching for `AuthV4Inputs` instead of
 * `AuthV3Inputs` removes that step.
 *
 * The repo's convention is one file per circuit. It is overridden here on purpose: these
 * classes have no bodies, and six near-empty files would scatter one feature across the
 * folder.
 */

/**
 * authV4 inputs: authV3 over BLS12-381.
 *
 * @public
 * @class AuthV4Inputs
 * @extends {AuthV3Inputs}
 */
export class AuthV4Inputs extends AuthV3Inputs {
  // Safe as a field initializer, which runs only after the base constructor returns:
  // nothing in the AuthV2Inputs / AuthV3Inputs constructor chain reads `curve`. It is read
  // in `inputsMarshal`, by which time this value is in place.
  curve: Curve = BLS12381;
}

/**
 * authV4-8-32 inputs: `AuthV4Inputs` with the tree depths that circuit is compiled with.
 *
 * @public
 * @class AuthV4_8_32Inputs
 * @extends {AuthV4Inputs}
 */
export class AuthV4_8_32Inputs extends AuthV4Inputs {
  constructor() {
    super({ mtLevel: 8, mtLevelOnChain: 32 });
  }
}

/**
 * authV4 public signals. Also serves authV4-8-32: `AuthV2PubSignals` reads a fixed three
 * signals and has no notion of tree depth, so the two circuits share one unmarshaller —
 * which is exactly what `circuitValidator` registers for both.
 *
 * The curve has to go through the constructor rather than a field initializer, because the
 * base stores it in a private field during construction.
 *
 * @public
 * @class AuthV4PubSignals
 * @extends {AuthV2PubSignals}
 */
export class AuthV4PubSignals extends AuthV2PubSignals {
  constructor(opts?: { curve?: Curve }) {
    super({ curve: opts?.curve ?? BLS12381 });
  }
}

/**
 * credentialAtomicQueryV4 inputs: credentialAtomicQueryV3 over BLS12-381.
 *
 * The `-16-16-64` subversion differs only in tree depths, which are set through the
 * inherited constructor: `new AtomicQueryV4Inputs({ mtLevel: 16, mtLevelClaim: 16 })`.
 *
 * @public
 * @class AtomicQueryV4Inputs
 * @extends {AtomicQueryV3Inputs}
 */
export class AtomicQueryV4Inputs extends AtomicQueryV3Inputs {
  // As above: the AtomicQueryV3Inputs constructor only sets tree depths, never reads `curve`.
  curve: Curve = BLS12381;
}

/**
 * credentialAtomicQueryV4 public signals, for the circuit and its `-16-16-64` subversion.
 *
 * @public
 * @class AtomicQueryV4PubSignals
 * @extends {AtomicQueryV3PubSignals}
 */
export class AtomicQueryV4PubSignals extends AtomicQueryV3PubSignals {
  constructor(opts?: { mtLevel?: number; mtLevelClaim?: number; curve?: Curve }) {
    super({ ...opts, curve: opts?.curve ?? BLS12381 });
  }
}

/**
 * credentialAtomicQueryV4OnChain inputs: credentialAtomicQueryV3OnChain over BLS12-381.
 *
 * The `-16-16-64-16-32` subversion differs only in tree depths, which are set through the
 * inherited constructor:
 * `new AtomicQueryV4OnChainInputs({ mtLevel: 16, mtLevelClaim: 16, mtLevelOnChain: 32 })`.
 *
 * There is no public signals subclass. `circuitValidator` registers
 * `AtomicQueryV3OnChainPubSignals`, and `getUnmarshallerForCircuitId` passes it the curve.
 *
 * @public
 * @class AtomicQueryV4OnChainInputs
 * @extends {AtomicQueryV3OnChainInputs}
 */
export class AtomicQueryV4OnChainInputs extends AtomicQueryV3OnChainInputs {
  // As above: the AtomicQueryV3OnChainInputs constructor only sets tree depths.
  curve: Curve = BLS12381;
}

/**
 * stateTransitionV4 inputs: stateTransition over BLS12-381.
 *
 * @public
 * @class StateTransitionV4Inputs
 * @extends {StateTransitionInputs}
 */
export class StateTransitionV4Inputs extends StateTransitionInputs {
  // As above: StateTransitionInputs has no constructor and only reads `curve` in `inputsMarshal`.
  curve: Curve = BLS12381;
}

/**
 * stateTransitionV4 public signals. The curve goes through the constructor, as for the other
 * V4 public signals: the base stores it in a private field during construction.
 *
 * @public
 * @class StateTransitionV4PubSignals
 * @extends {StateTransitionPubSignals}
 */
export class StateTransitionV4PubSignals extends StateTransitionPubSignals {
  constructor(opts?: { curve?: Curve }) {
    super({ curve: opts?.curve ?? BLS12381 });
  }
}

/**
 * linkedMultiQueryV2 inputs.
 *
 * There is no curve to preset. linkedMultiQueryV2 is compiled over BLS12-381 like the rest
 * of the V4 family, but nothing `LinkedMultiQueryInputs` marshals is curve-dependent: it
 * emits claim slots, merkle paths, operators and values, with no Poseidon hash, no
 * signature and no field range check. The curve-dependent part of this circuit, the query
 * hash, is computed outside these classes by `calculateQueryHashV3`, which takes the curve
 * to work in. The subclass exists so the V4 family has a name for the circuit, and to record
 * that the absence of a `curve` field here is a finding and not an oversight.
 *
 * @public
 * @class LinkedMultiQueryV2Inputs
 * @extends {LinkedMultiQueryInputs}
 */
export class LinkedMultiQueryV2Inputs extends LinkedMultiQueryInputs {}

/**
 * linkedMultiQueryV2 public signals. Curve-free for the same reason as the inputs: every
 * signal is a plain integer that is never range-checked against a field.
 *
 * @public
 * @class LinkedMultiQueryV2PubSignals
 * @extends {LinkedMultiQueryPubSignals}
 */
export class LinkedMultiQueryV2PubSignals extends LinkedMultiQueryPubSignals {}
