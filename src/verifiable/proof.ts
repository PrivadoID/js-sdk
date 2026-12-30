import { Hash, Proof } from '@iden3/js-merkletree';
import {
  ProofType,
  CredentialStatusType,
  RefreshServiceType,
  DisplayMethodType
} from './constants';
import { TreeState } from '../circuits';
import { Hex } from '@iden3/js-crypto';
import { Claim, DID } from '@iden3/js-iden3-core';
import { BLS12381, BN254, type Curve } from '../circuits/curves';
import { jubjubKeyApiForCurve, type JubjubSignature } from '../kms/key-providers/jubjub-curves';
import { JsonDocumentObject, JSONObject } from '../iden3comm';

/**
 * Represents the published state of the issuer
 *
 * @public
 * @interface   State
 */
export interface State {
  txId?: string;
  blockTimestamp?: number;
  blockNumber?: number;
  rootOfRoots: Hash;
  claimsTreeRoot: Hash;
  revocationTreeRoot: Hash;
  value: Hash;
  status?: string;
}

/**
 * Iden3SparseMerkleProof is a iden3 protocol merkle tree proof
 *
 * @public
 * @class Iden3SparseMerkleTreeProof
 */
export class Iden3SparseMerkleTreeProof {
  type: ProofType;
  issuerData: {
    id: DID;
    state: State;
  };
  mtp: Proof;
  coreClaim: Claim;
  /**
   * Creates an instance of Iden3SparseMerkleTreeProof.
   * @param {object} obj
   */
  constructor(obj: {
    issuerData: {
      id: DID;
      state: State;
    };
    mtp: Proof;
    coreClaim: Claim;
  }) {
    this.coreClaim = obj.coreClaim;
    this.issuerData = obj.issuerData;
    this.type = ProofType.Iden3SparseMerkleTreeProof;
    this.mtp = obj.mtp;
  }

  /**
   *
   *
   * @returns `json object in serialized presentation`
   */
  toJSON() {
    const issuerId = this.issuerData.id;
    return {
      issuerData: {
        id: issuerId.string(),
        state: {
          ...this.issuerData.state,
          rootOfRoots: this.issuerData.state.rootOfRoots.hex(),
          claimsTreeRoot: this.issuerData.state.claimsTreeRoot.hex(),
          revocationTreeRoot: this.issuerData.state.revocationTreeRoot.hex(),
          value: this.issuerData.state.value.hex()
        }
      },
      type: this.type,
      coreClaim: this.coreClaim.hex(),
      mtp: this.mtp.toJSON()
    };
  }

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  static fromJSON(obj: any) {
    let mtp: Proof;
    if (obj?.mtp?.notEmpties && obj?.mtp?.depth && obj?.mtp?.siblings) {
      // legacy

      const ne = obj?.mtp?.notEmpties;
      const notEmpties = ne instanceof Uint8Array ? ne : new Uint8Array(Object.values(ne));
      const siblingsHashes = obj?.mtp?.siblings.map((h: unknown) =>
        Hash.fromString(JSON.stringify(h))
      );
      const allSiblings = Proof.buildAllSiblings(obj?.mtp?.depth, notEmpties, siblingsHashes);
      let nodeAux = obj.mtp.nodeAux || obj.mtp.node_aux;
      if (nodeAux) {
        nodeAux = {
          key: Hash.fromString(JSON.stringify(nodeAux.key)),
          value: Hash.fromString(JSON.stringify(nodeAux.value))
        };
      }
      mtp = new Proof({ existence: obj?.mtp.existence, nodeAux: nodeAux, siblings: allSiblings });
    } else {
      mtp = Proof.fromJSON(obj.mtp);
    }

    return new Iden3SparseMerkleTreeProof({
      coreClaim: new Claim().fromHex(obj.coreClaim),
      mtp,
      issuerData: {
        id: DID.parse(obj.issuerData.id),
        state: {
          ...obj.issuerData.state,
          rootOfRoots: Hash.fromHex(obj.issuerData.state.rootOfRoots),
          claimsTreeRoot: Hash.fromHex(obj.issuerData.state.claimsTreeRoot),
          revocationTreeRoot: Hash.fromHex(obj.issuerData.state.revocationTreeRoot),
          value: Hash.fromHex(obj.issuerData.state.value)
        }
      }
    });
  }
}

/**
 * The constructor payload shared by the two claim-signature proof suites.
 *
 * @public
 * @interface   JubjubSignatureProofInit
 */
export interface JubjubSignatureProofInit {
  issuerData: {
    id: DID;
    state: State;
    authCoreClaim: Claim;
    mtp: Proof;
    credentialStatus: CredentialStatus;
  };
  coreClaim: Claim;
  signature: JubjubSignature;
}

/**
 * A signature of the core claim by the issuer's Jubjub key.
 *
 * The two concrete suites, {@link BJJSignatureProof2021} and {@link JJSignatureProof2026},
 * have the same wire shape and differ only in their `type` and in the curve the signature
 * lives on. Nothing in the serialized proof distinguishes the curves - both compress to 64
 * bytes - so the `type` is the discriminator, and it is what `fromJSON` dispatches on.
 *
 * @public
 * @class JubjubSignatureProof
 */
export abstract class JubjubSignatureProof {
  type: ProofType;
  /**
   * The curve the signature, the issuer's key and the claim hashes live on. Each suite
   * declares its own, so a verifier reads it off the proof instead of mapping the type
   * back to a curve at every use.
   *
   * Declared as a prototype accessor rather than an instance field on purpose: the curve
   * is a property of the suite, not of a particular proof, and keeping it off the instance
   * keeps it out of `{...proof}`, `Object.keys` and `structuredClone` - a Curve carries its
   * Poseidon function, which no structured clone survives. `toJSON` below lists its fields
   * explicitly, so the serialized proof is unchanged either way.
   */
  abstract get curve(): Curve;
  issuerData: {
    id: DID;
    state: State;
    authCoreClaim: Claim;
    mtp: Proof;
    credentialStatus: CredentialStatus;
  };
  signature: JubjubSignature;
  coreClaim: Claim;

  protected constructor(type: ProofType, obj: JubjubSignatureProofInit) {
    this.type = type;
    this.issuerData = obj.issuerData;
    this.coreClaim = obj.coreClaim;
    this.signature = obj.signature;
  }

  /**
   * toJSON is a method to serialize the proof to json
   *
   * @returns `json object in serialized presentation`
   */
  toJSON() {
    return {
      issuerData: {
        id: this.issuerData.id.string(),
        state: {
          ...this.issuerData.state,
          rootOfRoots: this.issuerData.state.rootOfRoots.hex(),
          claimsTreeRoot: this.issuerData.state.claimsTreeRoot.hex(),
          revocationTreeRoot: this.issuerData.state.revocationTreeRoot.hex(),
          value: this.issuerData.state.value.hex()
        },
        mtp: this.issuerData.mtp.toJSON(),
        authCoreClaim: this.issuerData.authCoreClaim.hex(),
        credentialStatus: this.issuerData.credentialStatus
      },
      type: this.type,
      coreClaim: this.coreClaim.hex(),
      signature: Hex.encodeString(this.signature.compress())
    };
  }
}

/**
 * Rebuilds the constructor payload of a signature proof from its json form, reading the
 * signature on the given curve.
 *
 * @param obj - the serialized proof
 * @param curve - the curve the issuer signed on
 * @returns the payload a signature proof constructor takes
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const signatureProofFromJSON = (obj: any, curve: Curve): JubjubSignatureProofInit => ({
  issuerData: {
    id: DID.parse(obj.issuerData.id),
    mtp: Proof.fromJSON(obj.issuerData.mtp),
    state: {
      ...obj.issuerData.state,
      rootOfRoots: Hash.fromHex(obj.issuerData.state.rootOfRoots),
      claimsTreeRoot: Hash.fromHex(obj.issuerData.state.claimsTreeRoot),
      revocationTreeRoot: Hash.fromHex(obj.issuerData.state.revocationTreeRoot),
      value: Hash.fromHex(obj.issuerData.state.value)
    },
    credentialStatus: obj.issuerData.credentialStatus,
    authCoreClaim: new Claim().fromHex(obj.issuerData.authCoreClaim)
  },
  coreClaim: new Claim().fromHex(obj.coreClaim),
  signature: jubjubKeyApiForCurve(curve).signatureFromCompressed(
    Uint8Array.from(Hex.decodeString(obj.signature)).slice(0, 64)
  )
});

/**
 *
 * BJJSignatureProof2021 is a signature of core claim by a BabyJubJub (BN254) key
 * @public
 * @class BJJSignatureProof2021
 */
export class BJJSignatureProof2021 extends JubjubSignatureProof {
  get curve(): Curve {
    return BN254;
  }

  constructor(obj: JubjubSignatureProofInit) {
    super(ProofType.BJJSignature, obj);
  }

  /**
   * fromJSON is a method to deserialize BJJSignatureProof2021 from json
   * @param obj
   */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  static fromJSON(obj: any): BJJSignatureProof2021 {
    return new BJJSignatureProof2021(signatureProofFromJSON(obj, BN254));
  }
}

/**
 *
 * JJSignatureProof2026 is a signature of core claim by a Jubjub (BLS12-381) key.
 *
 * The BLS12-381 counterpart of {@link BJJSignatureProof2021}: same wire shape, different
 * curve. A credential issued by a BLS12-381 identity carries this proof, and its `type` is
 * the only thing that tells a reader which curve to parse the signature on.
 *
 * @public
 * @class JJSignatureProof2026
 */
export class JJSignatureProof2026 extends JubjubSignatureProof {
  get curve(): Curve {
    return BLS12381;
  }

  constructor(obj: JubjubSignatureProofInit) {
    super(ProofType.JJSignature, obj);
  }

  /**
   * fromJSON is a method to deserialize JJSignatureProof2026 from json
   * @param obj
   */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  static fromJSON(obj: any): JJSignatureProof2026 {
    return new JJSignatureProof2026(signatureProofFromJSON(obj, BLS12381));
  }
}

/**
 * Builds the claim-signature proof suite of a curve.
 *
 * @param curve - the curve the issuer signed on
 * @param obj - the proof payload
 * @returns a JJSignatureProof2026 on BLS12-381, a BJJSignatureProof2021 otherwise
 */
export const newSignatureProof = (
  curve: Curve,
  obj: JubjubSignatureProofInit
): JubjubSignatureProof =>
  // compare by name, never by identity: bundles hold private copies of the Curve class
  curve.name === BLS12381.name ? new JJSignatureProof2026(obj) : new BJJSignatureProof2021(obj);

/**
 *  Query represents structure for query to atomic circuit
 *
 * @public
 * @interface   ProofQuery
 */
export interface ProofQuery {
  allowedIssuers?: string[];
  credentialSubject?: JsonDocumentObject;
  schema?: string; // string url
  claimId?: string;
  credentialSubjectId?: string;
  context?: string;
  type?: string;
  skipClaimRevocationCheck?: boolean;
  proofType?: string;
  groupId?: number;
  params?: JSONObject;
  expirationDate?: JsonDocumentObject;
  issuanceDate?: JsonDocumentObject;
  credentialStatus?: JsonDocumentObject;
}

/**
 * Proof with MerkleTree info
 *
 * @public
 * @interface   MerkleTreeProofWithTreeState
 */
export interface MerkleTreeProofWithTreeState {
  proof: Proof;
  treeState: TreeState;
}

/**
 *
 * CredentialStatus contains type and revocation Url
 * @public
 * @interface   CredentialStatus
 */
export interface CredentialStatus {
  id: string;
  type: CredentialStatusType;
  revocationNonce?: number;
  statusIssuer?: { id: string; type: CredentialStatusType; revocationNonce?: number };
}

/**
 * RefreshService contains type and id
 * @public
 * @interface   RefreshService
 */
export interface RefreshService {
  id: string;
  type: RefreshServiceType | string;
}

/**
 * DisplayMethod contains type and id
 * @public
 * @interface   DisplayMethod
 */
export interface DisplayMethod {
  id: string;
  type: DisplayMethodType | string;
}
