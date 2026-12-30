import type { JubjubSignature } from '../kms/key-providers/jubjub-curves';
import { Claim, Claim as CoreClaim, Id } from '@iden3/js-iden3-core';
import { Hash, Proof } from '@iden3/js-merkletree';
import { Operators, QueryOperators } from './comparer';

/**
 * TreeState is model for merkle tree roots
 *
 * @public
 * @interface   TreeState
 */
export interface TreeState {
  state: Hash;
  claimsRoot: Hash;
  revocationRoot: Hash;
  rootOfRoots: Hash;
}

/**
 * claim non revocation status for circuit
 * TreeState and Proof of inclusion / non-inclusion
 *
 * @public
 * @interface   ClaimNonRevStatus
 */
export interface ClaimNonRevStatus {
  treeState: TreeState;
  proof: Proof;
}
/**
 * Query represents basic request to claim slot verification
 *
 * @public
 * @class Query
 */
export class Query {
  slotIndex!: number;
  values!: bigint[];
  operator!: number;
  valueProof!: ValueProof;

  /**
   * Validates Query instance
   *
   */
  validate(): void {
    if (
      this.operator !== QueryOperators.$noop &&
      this.operator !== QueryOperators.$sd &&
      this.values?.some((v) => typeof v !== 'bigint')
    )
      throw new Error(CircuitError.EmptyQueryValue);
  }

  validateValueArraySize(maxArrSize: number): void {
    if (
      [Operators.NOOP, Operators.SD, Operators.NULLIFY].includes(this.operator) &&
      this.values.length !== 0
    ) {
      throw new Error(CircuitError.InvalidValuesArrSize);
    } else if (
      [
        Operators.EQ,
        Operators.LT,
        Operators.GT,
        Operators.NE,
        Operators.LTE,
        Operators.GTE,
        Operators.EXISTS
      ].includes(this.operator) &&
      this.values.length !== 1
    ) {
      throw new Error(CircuitError.InvalidValuesArrSize);
    } else if (
      [Operators.BETWEEN, Operators.NONBETWEEN].includes(this.operator) &&
      this.values.length !== 2
    ) {
      throw new Error(CircuitError.InvalidValuesArrSize);
    } else if (
      [Operators.IN, Operators.NIN].includes(this.operator) &&
      this.values.length > maxArrSize
    ) {
      throw new Error(CircuitError.InvalidValuesArrSize);
    }
  }
}

/**
 * CircuitID is alias for circuit identifier
 *
 * @enum {number}
 */
export enum CircuitId {
  // AuthV2 is a type that must be used for authV2.circom
  AuthV2 = 'authV2',
  // AuthV3 is a type that must be used for authV3.circom
  AuthV3 = 'authV3',
  // AuthV3_8_32 is a type that must be used for authV3-8-32.circom
  AuthV3_8_32 = 'authV3-8-32',
  // AuthV4 is a type that must be used for authV4.circom
  AuthV4 = 'authV4',
  // AuthV4_8_32 is a type that must be used for authV4-8-32.circom
  AuthV4_8_32 = 'authV4-8-32',
  // StateTransition is a type that must be used for stateTransition.circom
  StateTransition = 'stateTransition',
  // StateTransitionV4 is a type that must be used for stateTransitionV4.circom
  StateTransitionV4 = 'stateTransitionV4',
  // AtomicQueryMTPV2 is a type for credentialAtomicQueryMTPV2.circom
  AtomicQueryMTPV2 = 'credentialAtomicQueryMTPV2',
  // AtomicQueryMTPV2OnChain is a type for credentialAtomicQueryMTPV2OnChain.circom
  AtomicQueryMTPV2OnChain = 'credentialAtomicQueryMTPV2OnChain',
  // AtomicQuerySig is a type for credentialAttrQuerySig.circom
  AtomicQuerySigV2 = 'credentialAtomicQuerySigV2',
  // AtomicQuerySigOnChain is a type for credentialAtomicQuerySigOnChain.circom
  AtomicQuerySigV2OnChain = 'credentialAtomicQuerySigV2OnChain',
  /**
   * @beta
   */
  // AtomicQueryV3CircuitID is a type for credentialAtomicQueryV3.circom
  AtomicQueryV3 = 'credentialAtomicQueryV3-beta.1',
  /**
   * @beta
   */
  // AtomicQueryV3OnChainCircuitID is a type for credentialAtomicQueryV3OnChain.circom
  AtomicQueryV3OnChain = 'credentialAtomicQueryV3OnChain-beta.1',
  LinkedMultiQuery10 = 'linkedMultiQuery10-beta.1',

  AtomicQueryV3Stable = 'credentialAtomicQueryV3',

  AtomicQueryV3OnChainStable = 'credentialAtomicQueryV3OnChain',

  LinkedMultiQueryStable = 'linkedMultiQuery',

  // AtomicQueryV4 is a type for credentialAtomicQueryV4.circom
  AtomicQueryV4 = 'credentialAtomicQueryV4',

  // AtomicQueryV4OnChain is a type for credentialAtomicQueryV4OnChain.circom
  AtomicQueryV4OnChain = 'credentialAtomicQueryV4OnChain',

  // LinkedMultiQueryV2 is a type for linkedMultiQueryV2.circom
  LinkedMultiQueryV2 = 'linkedMultiQueryV2'
}

/**
 * Claim structure for circuit inputs
 *
 * @public
 * @class CircuitClaim
 */
export class CircuitClaim {
  issuerId!: Id;
  claim!: CoreClaim;
  treeState!: TreeState;
  proof!: Proof;
  nonRevProof!: ClaimNonRevStatus; // Claim non revocation proof
  signatureProof!: BJJSignatureProof;
}

/**
 *
 * Claim for circuit with non revocation proof and signature proof
 * @public
 * @interface   ClaimWithSigProof
 */
export interface ClaimWithSigProof {
  issuerID?: Id;
  claim?: Claim;
  nonRevProof?: MTProof;
  signatureProof?: BJJSignatureProof;
}

/**
 * Claim for circuit with non revocation proof and proof of merkle tree inclusion
 *
 * @public
 * @interface   ClaimWithMTPProof
 */
export interface ClaimWithMTPProof {
  issuerID?: Id;
  claim?: Claim;
  incProof?: MTProof;
  nonRevProof?: MTProof;
}

/**
 * prepared bjj signature for circuits with auth bjj claim data
 *
 * @public
 * @interface   BJJSignatureProof
 */
export interface BJJSignatureProof {
  signature: JubjubSignature;
  issuerAuthClaim?: Claim;
  issuerAuthIncProof: MTProof;
  issuerAuthNonRevProof: MTProof;
}

/**
 * prepared mtp with a tree state
 *
 * @public
 * @interface   MTProof
 */
export interface MTProof {
  proof?: Proof;
  treeState?: TreeState;
}
/**
 * global identity state proof
 *
 * @public
 * @interface   GISTProof
 */
export interface GISTProof {
  root: Hash;
  proof: Proof;
}

/**
 * List of errors of circuit inputs processing
 *
 * @enum {number}
 */
export enum CircuitError {
  EmptyAuthClaimProof = 'empty auth claim mtp proof',
  EmptyAuthClaimProofInTheNewState = 'empty auth claim mtp proof in the new state',
  EmptyAuthClaimNonRevProof = 'empty auth claim non-revocation mtp proof',
  EmptyChallengeSignature = 'empty challenge signature',
  EmptyClaimSignature = 'empty claim signature',
  EmptyClaimProof = 'empty claim mtp proof',
  EmptyClaimNonRevProof = 'empty claim non-revocation mtp proof',
  EmptyIssuerAuthClaimProof = 'empty issuer auth claim mtp proof',
  EmptyIssuerAuthClaimNonRevProof = 'empty issuer auth claim non-revocation mtp proof',
  EmptyJsonLDQueryProof = 'empty JSON-LD query mtp proof',
  EmptyJsonLDQueryValue = 'empty JSON-LD query value',
  EmptyJsonLDQueryPath = 'empty JSON-LD query path',
  EmptyQueryValue = 'empty query value',
  EmptyJsonLDQueryValues = 'empty JSON-LD query values',
  EmptyId = 'empty Id',
  EmptyChallenge = 'empty challenge',
  EmptyGISTProof = 'empty GIST merkle tree proof',
  EmptyTreeState = 'empty tree state',
  EmptyRequestID = 'empty request ID',
  InvalidProofType = 'invalid proof type',
  InvalidValuesArrSize = 'invalid query Values array size',
  InvalidOperationType = 'invalid operation type'
}

/**
 * ValueProof represents a Merkle Proof for a value stored as MT
 *
 * @public
 * @class ValueProof
 */
export class ValueProof {
  path: bigint;
  value: bigint;
  mtp: Proof;

  /**
   * Creates an instance of ValueProof.
   */
  constructor() {
    this.path = BigInt(0);
    this.value = BigInt(0);
    this.mtp = new Proof();
  }

  /**
   * validates instance of ValueProof
   *
   */
  validate(): void {
    if (typeof this.path !== 'bigint') {
      throw new Error(CircuitError.EmptyJsonLDQueryPath);
    }
    if (typeof this.value !== 'bigint') {
      throw new Error(CircuitError.EmptyJsonLDQueryValue);
    }
    if (!this.mtp) {
      throw new Error(CircuitError.EmptyJsonLDQueryProof);
    }
  }
}
