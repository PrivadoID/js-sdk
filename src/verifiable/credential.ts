/* eslint-disable @typescript-eslint/no-explicit-any */
import {
  BJJSignatureProof2021,
  JJSignatureProof2026,
  JubjubSignatureProof,
  Iden3SparseMerkleTreeProof,
  CredentialStatus,
  RefreshService,
  DisplayMethod
} from './proof';
import {
  Claim,
  DID,
  MerklizedRootPosition as MerklizedRootPositionCore,
  IdPosition,
  ClaimOptions,
  getChainId
} from '@iden3/js-iden3-core';
import { Proof, Hash, rootFromProof, verifyProof } from '@iden3/js-merkletree';
import { Merklizer, Options } from '@iden3/js-jsonld-merklization';
import { BN254, coreCurveFor, type Curve } from '../circuits/curves';
import { jubjubKeyApiForCurve, poseidonForCurve } from '../kms';
import { CredentialRequest, CredentialStatusResolverRegistry } from '../credentials';
import { getUserDIDFromCredential } from '../credentials/utils';
import { byteEncoder, validateDIDDocumentAuth } from '../utils';
import {
  CredentialStatusType,
  MerklizedRootPosition,
  ProofType,
  SubjectPosition,
  VerifiableConstants
} from './constants';
import {
  calculateCoreSchemaHash,
  CoreClaimCreationOptions,
  findCredentialType,
  parseCoreClaimSlots
} from './core-utils';

import { JsonDocumentObject } from '../iden3comm';
import jsonld from 'jsonld';

/**
 * Settles which curve a proof is verified on.
 *
 * A claim-signature proof names its curve through its suite, so a caller never has to; the
 * other proof types carry nothing that says, and fall back to what the caller asked for,
 * BN254 by default. A caller that asserts a curve the proof contradicts has a bug, so say so
 * rather than quietly honouring one of the two.
 *
 * @param proofCurve - the curve the proof itself declares, if it declares one
 * @param requested - the curve the caller passed in options, if any
 * @returns the curve to verify on
 */
const reconcileProofCurve = (
  proofCurve: Curve | undefined,
  requested: Curve | undefined
): Curve => {
  // compare by name, never by identity: bundles hold private copies of the Curve class
  if (proofCurve && requested && proofCurve.name !== requested.name) {
    throw new Error(
      `curve mismatch: ${requested.name} was requested but the proof is on ${proofCurve.name}`
    );
  }
  return proofCurve ?? requested ?? BN254;
};

/**
 * W3C Verifiable credential
 *
 * @public
 * @export
 * @class W3CCredential
 */
export class W3CCredential {
  id = '';
  '@context': string[] = [];
  type: string[] = [];
  expirationDate?: string;
  refreshService?: RefreshService;
  displayMethod?: DisplayMethod;
  issuanceDate?: string;
  credentialSubject: JsonDocumentObject = {};
  credentialStatus!: CredentialStatus;
  issuer = '';
  credentialSchema!: CredentialSchema;
  proof?: object | unknown[];

  /**
   *
   * @param issuer - DID of the issuer
   * @param request - Credential request
   * @returns - W3C Credential
   */
  static fromCredentialRequest(issuer: DID, request: CredentialRequest): W3CCredential {
    if (!request.id) {
      throw new Error('Credential id is required');
    }
    if (!request.context) {
      throw new Error('Credential context is required');
    }

    const context = [
      VerifiableConstants.JSONLD_SCHEMA.W3C_CREDENTIAL_2018,
      VerifiableConstants.JSONLD_SCHEMA.IDEN3_CREDENTIAL,
      ...request.context
    ];

    const credentialType = [
      VerifiableConstants.CREDENTIAL_TYPE.W3C_VERIFIABLE_CREDENTIAL,
      request.type
    ];

    const credentialSubject = request.credentialSubject;
    credentialSubject['type'] = request.type;

    const cr = new W3CCredential();
    cr.id = request.id;
    cr['@context'] = context;
    cr.type = credentialType;
    cr.credentialSubject = credentialSubject;
    cr.issuer = issuer.string();
    cr.credentialSchema = {
      id: request.credentialSchema,
      type: VerifiableConstants.JSON_SCHEMA_VALIDATOR
    };
    cr.credentialStatus = W3CCredential.buildCredentialStatus(request, issuer);

    request.expiration && (cr.expirationDate = new Date(request.expiration).toISOString());
    request.refreshService && (cr.refreshService = request.refreshService);
    request.displayMethod && (cr.displayMethod = request.displayMethod);
    request.issuanceDate && (cr.issuanceDate = new Date(request.issuanceDate).toISOString());

    return cr;
  }

  /**
   * Builds credential status
   * @param {CredentialRequest} request
   * @returns `CredentialStatus`
   */
  private static buildCredentialStatus(request: CredentialRequest, issuer: DID): CredentialStatus {
    const credentialStatus: CredentialStatus = {
      id: request.revocationOpts.id,
      type: request.revocationOpts.type,
      revocationNonce: request.revocationOpts.nonce
    };

    switch (request.revocationOpts.type) {
      case CredentialStatusType.SparseMerkleTreeProof:
        return {
          ...credentialStatus,
          id: `${credentialStatus.id.replace(/\/$/, '')}/${credentialStatus.revocationNonce}`
        };
      case CredentialStatusType.Iden3ReverseSparseMerkleTreeProof:
        return {
          ...credentialStatus,
          id: request.revocationOpts.issuerState
            ? `${credentialStatus.id.replace(/\/$/, '')}/node?state=${
                request.revocationOpts.issuerState
              }`
            : `${credentialStatus.id.replace(/\/$/, '')}`
        };
      case CredentialStatusType.Iden3OnchainSparseMerkleTreeProof2023: {
        const issuerId = DID.idFromDID(issuer);
        const chainId = getChainId(DID.blockchainFromId(issuerId), DID.networkIdFromId(issuerId));
        const searchParams = [
          ['revocationNonce', request.revocationOpts.nonce?.toString() || ''],
          ['contractAddress', `${chainId}:${request.revocationOpts.id}`],
          ['state', request.revocationOpts.issuerState || '']
        ]
          .filter(([, value]) => Boolean(value))
          .map(([key, value]) => `${key}=${value}`)
          .join('&');

        return {
          ...credentialStatus,
          // `[did]:[methodid]:[chain]:[network]:[id]/credentialStatus?(revocationNonce=value)&[contractAddress=[chainID]:[contractAddress]]&(state=issuerState)`
          id: `${issuer.string()}/credentialStatus?${searchParams}`
        };
      }
      default:
        return credentialStatus;
    }
  }

  toJSON() {
    return {
      ...this,
      proof: Array.isArray(this.proof)
        ? this.proof.map(this.proofToJSON)
        : this.proofToJSON(this.proof)
    };
  }

  private proofToJSON(p: any) {
    if (!p) {
      return p;
    }
    if (!p['type']) {
      throw new Error('proof must have type property');
    }
    switch (p.type) {
      case ProofType.Iden3SparseMerkleTreeProof:
      case ProofType.BJJSignature:
      case ProofType.JJSignature:
        return p.toJSON();
      default:
        return p;
    }
  }

  private static proofFromJSON = (p: any) => {
    if (!p) {
      return p;
    }
    if (!p['type']) {
      throw new Error('proof must have type property');
    }
    switch (p.type) {
      case ProofType.Iden3SparseMerkleTreeProof:
        return Iden3SparseMerkleTreeProof.fromJSON(p);
      case ProofType.BJJSignature:
        return BJJSignatureProof2021.fromJSON(p);
      case ProofType.JJSignature:
        return JJSignatureProof2026.fromJSON(p);
      default:
        return p;
    }
  };

  static fromJSON(obj: any): W3CCredential {
    const w = new W3CCredential();
    Object.assign(w, structuredClone(obj));
    w.proof = Array.isArray(w.proof)
      ? w.proof.map(W3CCredential.proofFromJSON)
      : W3CCredential.proofFromJSON(w.proof);

    return w;
  }
  /**
   * merklization of the verifiable credential
   *
   * @returns `Promise<Merklizer>`
   */
  async merklize(opts?: Options): Promise<Merklizer> {
    const credential = { ...this };
    delete credential.proof;
    return await Merklizer.merklizeJSONLD(JSON.stringify(credential), opts);
  }

  /**
   * gets core claim representation from credential proof
   *
   * @param {ProofType} proofType
   * @returns {*}  {(Claim | undefined)}
   */
  getCoreClaimFromProof(proofType: ProofType): Claim | undefined {
    if (Array.isArray(this.proof)) {
      for (const proof of this.proof) {
        const { claim, proofType: extractedProofType } = extractProof(proof);
        if (proofType === extractedProofType) {
          return claim;
        }
      }
    } else if (typeof this.proof === 'object') {
      const { claim, proofType: extractedProofType } = extractProof(this.proof);
      if (extractedProofType == proofType) {
        return claim;
      }
    }
    return undefined;
  }

  /**
   * gets core claim representation from W3CCredential
   *
   * @param {CoreClaimParsingOptions} [opts] - options to create core claim
   * @returns {*}  {(Promise<Claim>)}
   */
  async toCoreClaim(opts?: CoreClaimCreationOptions): Promise<Claim> {
    if (!opts) {
      opts = {
        revNonce: 0,
        version: 0,
        subjectPosition: SubjectPosition.Index,
        merklizedRootPosition: MerklizedRootPosition.None,
        updatable: false,
        merklizeOpts: {}
      };
    }

    const mz = await this.merklize(opts.merklizeOpts);

    const credentialType = findCredentialType(mz);

    const subjectId = this.credentialSubject['id'];

    const ldCtx = await jsonld.processContext(
      await jsonld.processContext(null, null, {}),
      this['@context'] as jsonld.JsonLdDocument,
      mz.options
    );

    const { slots, nonMerklized } = await parseCoreClaimSlots(
      ldCtx as unknown as { mappings: Map<string, Record<string, unknown>> },
      mz,
      credentialType
    );

    // if schema is for non merklized credential, root position must be set to none ('')
    // otherwise default position for merklized position is index.
    if (nonMerklized && opts.merklizedRootPosition !== MerklizedRootPosition.None) {
      throw new Error('merklized root position is not supported for non-merklized claims');
    }
    if (!nonMerklized && opts.merklizedRootPosition === MerklizedRootPosition.None) {
      opts.merklizedRootPosition = MerklizedRootPosition.Index;
    }

    const schemaHash = calculateCoreSchemaHash(byteEncoder.encode(credentialType));
    // slots are range checked against the issuer's field; BN254 unless the caller says otherwise
    const q = (opts.curve ?? BN254).modulus;
    const claim = Claim.newClaim(
      schemaHash,
      ClaimOptions.withIndexDataBytes(slots.indexA, slots.indexB, q),
      ClaimOptions.withValueDataBytes(slots.valueA, slots.valueB, q),
      ClaimOptions.withRevocationNonce(BigInt(opts.revNonce)),
      ClaimOptions.withVersion(opts.version)
    );

    if (opts.updatable) {
      claim.setFlagUpdatable(opts.updatable);
    }
    if (this.expirationDate) {
      claim.setExpirationDate(new Date(this.expirationDate));
    }
    if (subjectId) {
      const did = DID.parse(subjectId.toString());
      const id = DID.idFromDID(did);

      switch (opts.subjectPosition) {
        case '':
        case SubjectPosition.Index:
          claim.setIndexId(id);
          break;
        case SubjectPosition.Value:
          claim.setValueId(id);
          break;
        default:
          throw new Error('unknown subject position');
      }
    }

    switch (opts.merklizedRootPosition) {
      case MerklizedRootPosition.Index: {
        const mk = await this.merklize(opts.merklizeOpts);
        claim.setIndexMerklizedRoot((await mk.root()).bigInt());
        break;
      }
      case MerklizedRootPosition.Value: {
        const mk = await this.merklize(opts.merklizeOpts);
        claim.setValueMerklizedRoot((await mk.root()).bigInt());
        break;
      }
      case MerklizedRootPosition.None:
        break;
      default:
        throw new Error('unknown merklized root position');
    }

    return claim;
  }

  /**
   * checks BJJSignatureProof2021 in W3C VC
   *
   * Only the BN254 suite. Use {@link W3CCredential.getSignatureProof} to find the issuer's
   * claim signature whatever curve it was made on.
   *
   * @returns BJJSignatureProof2021 | undefined
   */
  getBJJSignature2021Proof(): BJJSignatureProof2021 | undefined {
    const proof = this.getProofByType(ProofType.BJJSignature);
    if (proof) {
      return proof as BJJSignatureProof2021;
    }
    return undefined;
  }

  /**
   * returns the issuer's claim-signature proof, on whichever curve it was made:
   * BJJSignature2021 on BN254, JJSignature2026 on BLS12-381
   *
   * @returns JubjubSignatureProof | undefined
   */
  getSignatureProof(): JubjubSignatureProof | undefined {
    const proof =
      this.getProofByType(ProofType.BJJSignature) ?? this.getProofByType(ProofType.JJSignature);
    if (proof) {
      return proof as JubjubSignatureProof;
    }
    return undefined;
  }

  /**
   * checks Iden3SparseMerkleTreeProof in W3C VC
   *
   * @returns {*}  {(Iden3SparseMerkleTreeProof | undefined)}
   */
  getIden3SparseMerkleTreeProof(): Iden3SparseMerkleTreeProof | undefined {
    const proof = this.getProofByType(ProofType.Iden3SparseMerkleTreeProof);
    if (proof) {
      return proof as Iden3SparseMerkleTreeProof;
    }
    return undefined;
  }

  /**
   * Verify credential proof
   *
   * @returns {*}  {(boolean)}
   */
  async verifyProof(
    proofType: ProofType,
    resolverURL: string,
    opts?: W3CProofVerificationOptions
  ): Promise<boolean> {
    const proof = this.getProofByType(proofType);
    if (!proof) {
      throw new Error('proof not found');
    }

    const coreClaim = this.getCoreClaimFromProof(proofType);
    if (!coreClaim) {
      throw new Error(`can't get core claim`);
    }

    // a claim-signature proof knows its own curve; for the other proof types the caller's
    // is all there is to go on
    const curve = reconcileProofCurve(
      proof instanceof JubjubSignatureProof ? proof.curve : undefined,
      opts?.curve
    );

    await this.verifyCoreClaimMatch(coreClaim, opts?.merklizeOptions, curve);

    switch (proofType) {
      case ProofType.BJJSignature:
      case ProofType.JJSignature: {
        if (!opts?.credStatusResolverRegistry) {
          throw new Error('please provide credential status resolver registry');
        }
        if (!(proof instanceof JubjubSignatureProof)) {
          throw new Error(
            `${proofType} proof must be deserialized with W3CCredential.fromJSON before it can be verified`
          );
        }
        const userDID = getUserDIDFromCredential(proof.issuerData.id, this);
        return this.verifySignatureProof(
          proof,
          coreClaim,
          resolverURL,
          userDID,
          opts.credStatusResolverRegistry
        );
      }
      case ProofType.Iden3SparseMerkleTreeProof: {
        return this.verifyIden3SparseMerkleTreeProof(
          proof as Iden3SparseMerkleTreeProof,
          coreClaim,
          resolverURL,
          curve
        );
      }
      default: {
        throw new Error('invalid proof type');
      }
    }
  }

  /**
   * Verify credential proofs
   *
   * @returns {*}  {(boolean)}
   */
  async verifyProofs(resolverURL: string, opts?: W3CProofVerificationOptions): Promise<boolean> {
    const proofsValidPromises = [];
    if (Array.isArray(this.proof)) {
      for (const proof of this.proof) {
        proofsValidPromises.push(this.verifyProof(proof['type'] as ProofType, resolverURL, opts));
      }
    } else {
      proofsValidPromises.push(
        this.verifyProof(
          (this.proof as unknown as { type: ProofType })['type'] as ProofType,
          resolverURL,
          opts
        )
      );
    }
    const proofsValid = await Promise.all(proofsValidPromises);
    return proofsValid.every((v) => v);
  }

  private async verifyCoreClaimMatch(
    coreClaim: Claim,
    merklizeOpts?: Options,
    curve: Curve = BN254
  ) {
    let merklizedRootPosition = '';

    const merklizedPosition = coreClaim.getMerklizedPosition();
    switch (merklizedPosition) {
      case MerklizedRootPositionCore.None:
        merklizedRootPosition = MerklizedRootPosition.None;
        break;
      case MerklizedRootPositionCore.Index:
        merklizedRootPosition = MerklizedRootPosition.Index;
        break;
      case MerklizedRootPositionCore.Value:
        merklizedRootPosition = MerklizedRootPosition.Value;
        break;
    }

    let subjectPosition = '';
    const idPosition = coreClaim.getIdPosition();
    switch (idPosition) {
      case IdPosition.None:
        subjectPosition = SubjectPosition.None;
        break;
      case IdPosition.Index:
        subjectPosition = SubjectPosition.Index;
        break;
      case IdPosition.Value:
        subjectPosition = SubjectPosition.Value;
        break;
    }

    const coreClaimOpts: CoreClaimCreationOptions = {
      revNonce: Number(coreClaim.getRevocationNonce()),
      version: coreClaim.getVersion(),
      merklizedRootPosition,
      subjectPosition,
      updatable: coreClaim.getFlagUpdatable(),
      merklizeOpts: merklizeOpts,
      curve
    };

    const credentialCoreClaim = await this.toCoreClaim(coreClaimOpts);
    if (coreClaim.hex() != credentialCoreClaim.hex()) {
      throw new Error('proof generated for another credential');
    }
  }

  /**
   * Verifies a claim-signature proof on the curve its suite names: BJJSignature2021 on
   * BN254, JJSignature2026 on BLS12-381. Every hash, key and range check below follows
   * `proof.curve`.
   */
  private async verifySignatureProof(
    proof: JubjubSignatureProof,
    coreClaim: Claim,
    resolverURL: string,
    userDID: DID,
    credStatusResolverRegistry: CredentialStatusResolverRegistry
  ): Promise<boolean> {
    const curve = proof.curve;

    // issuer auth claim
    const authClaim = proof.issuerData.authCoreClaim;
    const rawSlotsInt = authClaim.rawSlotsAsInts();
    const pubKey = jubjubKeyApiForCurve(curve).publicKeyFromXY(rawSlotsInt[2], rawSlotsInt[3]);

    // core claim hash
    const { hi, hv } = coreCurveFor(curve).hiHv(coreClaim);
    const claimHash = poseidonForCurve(curve).hash([hi, hv]);
    const signatureValid = pubKey.verifyPoseidon(claimHash, proof.signature);

    if (!signatureValid) {
      throw new Error('signature is not valid');
    }
    await validateDIDDocumentAuth(proof.issuerData.id, resolverURL, proof.issuerData.state.value);

    const credStatusType = proof.issuerData.credentialStatus.type;
    const credStatusResolver = await credStatusResolverRegistry.get(credStatusType);
    if (!credStatusResolver) {
      throw new Error(`please register credential status resolver for ${credStatusType} type`);
    }
    const credStatus = await credStatusResolver.resolve(proof.issuerData.credentialStatus, {
      issuerDID: proof.issuerData.id,
      userDID: userDID
    });
    const stateValid = validateTreeState(credStatus.issuer, curve);
    if (!stateValid) {
      throw new Error(
        'signature proof: invalid tree state of the issuer while checking credential status of singing key'
      );
    }

    const revocationNonce = BigInt(proof.issuerData.credentialStatus.revocationNonce || 0);
    if (revocationNonce !== proof.issuerData.authCoreClaim.getRevocationNonce()) {
      throw new Error(
        `revocation nonce mismatch: revocation nonce from core representation of auth credential is not the same as in its credential`
      );
    }
    const proofValid = await verifyProof(
      Hash.fromHex(credStatus.issuer.revocationTreeRoot),
      credStatus.mtp,
      revocationNonce,
      BigInt(0),
      curve
    );
    if (!proofValid) {
      throw new Error(`proof validation failed. revNonce=${revocationNonce}`);
    }
    if (credStatus.mtp.existence) {
      throw new Error('signature proof: singing key of the issuer is revoked');
    }
    return true;
  }

  private async verifyIden3SparseMerkleTreeProof(
    proof: Iden3SparseMerkleTreeProof,
    coreClaim: Claim,
    resolverURL: string,
    curve: Curve = BN254
  ): Promise<boolean> {
    await validateDIDDocumentAuth(proof.issuerData.id, resolverURL, proof.issuerData.state.value);
    // root from proof == issuerData.state.claimsTreeRoot
    const { hi, hv } = coreCurveFor(curve).hiHv(coreClaim);
    const rootFromProofValue = await rootFromProof(proof.mtp, hi, hv, curve);
    if (!rootFromProofValue.equals(proof.issuerData.state.claimsTreeRoot)) {
      throw new Error(
        'verifyIden3SparseMerkleTreeProof: root from proof not equal to issuer data claims tree root'
      );
    }
    return true;
  }

  private getProofByType(proofType: ProofType): unknown | undefined {
    if (Array.isArray(this.proof)) {
      for (const proof of this.proof) {
        if ((proof as { [k: string]: ProofType })?.type === proofType) {
          return proof;
        }
      }
    } else if ((this.proof as { [k: string]: ProofType })?.type == proofType) {
      return this.proof;
    }
    return undefined;
  }
}

/**
 * extracts core claim from Proof and returns Proof Type
 *
 * @param {object} proof - proof of vc
 * @returns {*}  {{ claim: Claim; proofType: ProofType }}
 */
export function extractProof(proof: object): { claim: Claim; proofType: ProofType } {
  if (proof instanceof Iden3SparseMerkleTreeProof) {
    return {
      claim: proof.coreClaim,
      proofType: ProofType.Iden3SparseMerkleTreeProof
    };
  }
  if (proof instanceof JubjubSignatureProof) {
    return { claim: proof.coreClaim, proofType: proof.type };
  }
  if (typeof proof === 'object') {
    const p = proof as { type: ProofType; coreClaim: string | Claim };
    const defaultProofType: ProofType = p.type;
    if (!defaultProofType) {
      throw new Error('proof type is not specified');
    }

    if (!p.coreClaim) {
      throw new Error(`coreClaim field is not defined in proof type ${defaultProofType}`);
    }

    const coreClaim = p.coreClaim instanceof Claim ? p.coreClaim : new Claim().fromHex(p.coreClaim);

    return { claim: coreClaim, proofType: defaultProofType as ProofType };
  }

  throw new Error('proof format is not supported');
}

/**
 * validate tree state by recalculating poseidon hash of roots and comparing with state
 *
 * @param {Issuer} treeState - issuer struct
 * @param {Curve} [curve] - curve the state is hashed over, BN254 by default
 * @returns {boolean}
 */
export function validateTreeState(treeState: Issuer, curve: Curve = BN254) {
  const ctrHash = treeState.claimsTreeRoot ? Hash.fromHex(treeState.claimsTreeRoot) : new Hash();
  const rtrHash = treeState.revocationTreeRoot
    ? Hash.fromHex(treeState.revocationTreeRoot)
    : new Hash();
  const rorHash = treeState.rootOfRoots ? Hash.fromHex(treeState.rootOfRoots) : new Hash();
  const wantState = poseidonForCurve(curve).hash([
    ctrHash.bigInt(),
    rtrHash.bigInt(),
    rorHash.bigInt()
  ]);

  const stateHash = treeState.state ? Hash.fromHex(treeState.state) : new Hash();
  return wantState === stateHash.bigInt();
}

/**
 * Credential schema vc
 *
 * @public
 * @interface   CredentialSchema
 */
export interface CredentialSchema {
  id: string;
  type: string;
}

/**
 * Issuer tree information
 *
 * @public
 * @interface   Issuer
 */
export interface Issuer {
  state?: string;
  rootOfRoots?: string;
  claimsTreeRoot?: string;
  revocationTreeRoot?: string;
}

/**
 *
 * RevocationStatus status of revocation nonce. Info required to check revocation state of claim in circuits
 * @public
 * @interface   RevocationStatus
 */
export interface RevocationStatus {
  mtp: Proof;
  issuer: Issuer;
}

/**
 *
 * Proof verification options
 * @public
 * @interface   W3CProofVerificationOptions
 */
export interface W3CProofVerificationOptions {
  credStatusResolverRegistry?: CredentialStatusResolverRegistry;
  merklizeOptions?: Options;
  /**
   * Curve the issuer's claims tree hashes in. A claim-signature proof names its own through
   * its suite - BJJSignature2021 is BN254, JJSignature2026 is BLS12-381 - and that is used
   * when this is left out; passing a curve that contradicts the proof's is an error. For the
   * proof types that name no curve this is the only source, and BN254 is the default.
   */
  curve?: Curve;
}
