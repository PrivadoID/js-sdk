/**
 * The issuer's curve picks the claim-signature proof suite, and the suite's type is the
 * only thing that says which curve the 64 compressed signature bytes belong to: both
 * curves compress to the same length, and a BLS12-381 signature decompresses as a
 * BabyJubJub point often enough that no range check on the bytes could tell them apart.
 *
 * None of this needs circuit artifacts, so unlike tests/proofs/v4-e2e.test.ts it always
 * runs.
 */
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import nock from 'nock';
import { Blockchain, DID, DidMethod, NetworkId } from '@iden3/js-iden3-core';
import { Hash } from '@iden3/js-merkletree';
import { Options } from '@iden3/js-jsonld-merklization';
import {
  BJJSignatureProof2021,
  BLS12381,
  BN254,
  CredentialRequest,
  CredentialStatusResolverRegistry,
  CredentialStatusType,
  CredentialWallet,
  ICredentialWallet,
  IDataStorage,
  IdentityCreationOptions,
  IdentityWallet,
  JJSignatureProof2026,
  JUBJUB_BLS12381,
  JUBJUB_BN254,
  JubjubKeyApi,
  JubjubSignatureProof,
  KMS,
  ProofType,
  VerifiableConstants,
  W3CCredential,
  W3CProofVerificationOptions,
  coreCurveFor,
  getKMSIdByAuthCredential,
  poseidonForCurve,
  type Curve
} from '../../src';
import {
  LocalTreeRevocationResolver,
  V4_NON_MERKLIZED_SCHEMA,
  V4_SEED_ISSUER,
  V4_SEED_USER,
  V4_STATE_STORAGE,
  SEED_ISSUER,
  SEED_USER,
  getInMemoryDataStorage,
  registerKeyProvidersInMemoryKMS
} from '../helpers';
import { schemaLoaderForTests } from '../mocks/schema';

describe('claim signature proof suites', () => {
  let idWallet: IdentityWallet;
  let credWallet: ICredentialWallet;
  let dataStorage: IDataStorage;
  let kms: KMS;
  let merklizeOpts: Options;
  let credStatusResolverRegistry: CredentialStatusResolverRegistry;

  const RESOLVER_HOST = 'http://resolver.example';
  const RESOLVER_URL = `${RESOLVER_HOST}/1.0/identifiers`;

  /**
   * Stands in for the universal resolver. `validateDIDDocumentAuth` needs an
   * `Iden3StateInfo2023` verification method for the state the proof was made against;
   * marking it published keeps the genesis branch out of this suite, which is about curves.
   */
  const nockDIDResolution = (did: DID, state: Hash) => {
    nock(RESOLVER_HOST)
      .get(`/1.0/identifiers/${encodeURIComponent(did.string())}`)
      .query({ state: state.hex() })
      .reply(200, {
        '@context': 'https://w3id.org/did-resolution/v1',
        didDocument: {
          id: did.string(),
          verificationMethod: [
            {
              id: `${did.string()}#stateInfo`,
              type: 'Iden3StateInfo2023',
              controller: did.string(),
              published: true
            }
          ]
        }
      });
  };

  const identityOpts: IdentityCreationOptions = {
    method: DidMethod.Iden3,
    blockchain: Blockchain.Polygon,
    networkId: NetworkId.Amoy,
    revocationOpts: {
      type: CredentialStatusType.Iden3ReverseSparseMerkleTreeProof,
      id: 'http://rhs.example',
      genesisPublishingDisabled: true
    }
  };

  const claimRequest = (subjectDID: DID, nonce: number): CredentialRequest => ({
    credentialSchema: V4_NON_MERKLIZED_SCHEMA,
    type: 'KYCAgeCredential',
    credentialSubject: {
      id: subjectDID.string(),
      birthday: 19960424,
      documentType: 99
    },
    expiration: 2793526400,
    revocationOpts: {
      type: CredentialStatusType.Iden3ReverseSparseMerkleTreeProof,
      id: 'http://rhs.example',
      nonce
    }
  });

  beforeAll(async () => {
    dataStorage = getInMemoryDataStorage(V4_STATE_STORAGE);
    credStatusResolverRegistry = new CredentialStatusResolverRegistry();
    credStatusResolverRegistry.register(
      CredentialStatusType.Iden3ReverseSparseMerkleTreeProof,
      new LocalTreeRevocationResolver(() => idWallet)
    );
    credWallet = new CredentialWallet(dataStorage, credStatusResolverRegistry);
    kms = registerKeyProvidersInMemoryKMS();
    idWallet = new IdentityWallet(kms, dataStorage, credWallet);
    merklizeOpts = { documentLoader: schemaLoaderForTests() };
  });

  afterEach(() => {
    nock.cleanAll();
  });

  for (const [curve, seeds, suite, typeName, keyApi] of [
    [BN254, [SEED_ISSUER, SEED_USER], BJJSignatureProof2021, 'BJJSignature2021', JUBJUB_BN254],
    [
      BLS12381,
      [V4_SEED_ISSUER, V4_SEED_USER],
      JJSignatureProof2026,
      'JJSignature2026',
      JUBJUB_BLS12381
    ]
  ] as [Curve, Uint8Array[], typeof BJJSignatureProof2021, string, JubjubKeyApi][]) {
    describe(curve.name, () => {
      let issuerDID: DID;
      let userDID: DID;

      beforeAll(async () => {
        const issuer = await idWallet.createIdentity({ ...identityOpts, seed: seeds[0], curve });
        const user = await idWallet.createIdentity({ ...identityOpts, seed: seeds[1], curve });
        issuerDID = issuer.did;
        userDID = user.did;
      });

      it(`issues ${typeName} and nothing else`, async () => {
        const cred = await idWallet.issueCredential(
          issuerDID,
          claimRequest(userDID, 7),
          merklizeOpts
        );
        const proofs = cred.proof as unknown[];
        expect(proofs).to.have.lengthOf(1);
        expect(proofs[0]).toBeInstanceOf(suite);
        expect(cred.getSignatureProof()?.type).to.be.eq(typeName);
        expect(JSON.parse(JSON.stringify(cred)).proof[0].type).to.be.eq(typeName);
      });

      it('round trips through JSON with the issuer signature intact', async () => {
        const cred = await idWallet.issueCredential(
          issuerDID,
          claimRequest(userDID, 8),
          merklizeOpts
        );
        const issued = cred.getSignatureProof() as JubjubSignatureProof;
        expect(issued).toBeInstanceOf(suite);

        const json = JSON.parse(JSON.stringify(cred));
        const restored = W3CCredential.fromJSON(json);
        const roundTripped = restored.getSignatureProof() as JubjubSignatureProof;
        expect(roundTripped).toBeInstanceOf(suite);

        // the same curve point came back, not a different one sharing its y coordinate
        expect(keyApi.r8s(roundTripped.signature)).to.deep.eq(keyApi.r8s(issued.signature));
        expect(JSON.stringify(restored)).to.be.eq(JSON.stringify(cred));

        // and the issuer's key still accepts it over the digest of the same claim
        const issuerAuth = await credWallet.getAuthBJJCredential(issuerDID);
        const pubKey = keyApi.publicKeyFromHex(
          await kms.publicKey(getKMSIdByAuthCredential(issuerAuth, curve))
        );
        const { hi, hv } = coreCurveFor(curve).hiHv(roundTripped.coreClaim);
        const digest = poseidonForCurve(curve).hash([hi, hv]);
        expect(pubKey.verifyPoseidon(digest, roundTripped.signature)).to.be.eq(true);
      });

      it('keeps the suite curve out of the serialized proof', async () => {
        const cred = await idWallet.issueCredential(
          issuerDID,
          claimRequest(userDID, 9),
          merklizeOpts
        );
        const proof = cred.getSignatureProof() as JubjubSignatureProof;
        // the suite knows its curve ...
        expect(proof.curve.name).to.be.eq(curve.name);
        // ... and says nothing about it on the wire: a verifier reads the type
        expect(Object.keys(JSON.parse(JSON.stringify(cred)).proof[0])).to.deep.eq([
          'issuerData',
          'type',
          'coreClaim',
          'signature'
        ]);
      });

      it('verifies through verifyProof with the credential status resolved', async () => {
        // revoke something else first, so the issuer's revocation tree is not empty: the
        // non-revocation proof of the signing key then carries real sibling hashes, and the
        // merkle check inside verification has to be on the issuer's curve to reproduce the
        // root. Against an empty tree the all-zero proof verifies under either curve.
        await idWallet.revokeCredential(
          issuerDID,
          await idWallet.issueCredential(issuerDID, claimRequest(userDID, 4242), merklizeOpts)
        );

        const cred = await idWallet.issueCredential(
          issuerDID,
          claimRequest(userDID, 10),
          merklizeOpts
        );
        const parsed = W3CCredential.fromJSON(JSON.parse(JSON.stringify(cred)));
        const proof = parsed.getSignatureProof() as JubjubSignatureProof;
        nockDIDResolution(proof.issuerData.id, proof.issuerData.state.value);

        const opts: W3CProofVerificationOptions = {
          credStatusResolverRegistry,
          merklizeOptions: merklizeOpts
        };
        // no `curve` in the options: the proof's suite is what says which one to verify on
        await expect(parsed.verifyProof(proof.type, RESOLVER_URL, opts)).resolves.toBe(true);
      });

      it('rejects a tampered signature', async () => {
        const cred = await idWallet.issueCredential(
          issuerDID,
          claimRequest(userDID, 11),
          merklizeOpts
        );
        const json = JSON.parse(JSON.stringify(cred));
        // flip one bit of S, the scalar half of the compressed signature; R8 stays a point
        // on the curve, so the proof still parses and it is the verification that fails
        const sig = json.proof[0].signature as string;
        const flipped = (parseInt(sig.slice(64, 66), 16) ^ 1).toString(16).padStart(2, '0');
        json.proof[0].signature = sig.slice(0, 64) + flipped + sig.slice(66);
        expect(json.proof[0].signature).to.not.be.eq(sig);

        const tampered = W3CCredential.fromJSON(json);
        const proof = tampered.getSignatureProof() as JubjubSignatureProof;
        nockDIDResolution(proof.issuerData.id, proof.issuerData.state.value);

        await expect(
          tampered.verifyProof(proof.type, RESOLVER_URL, {
            credStatusResolverRegistry,
            merklizeOptions: merklizeOpts
          })
        ).rejects.toThrow('signature is not valid');
      });

      it('refuses a curve the proof contradicts', async () => {
        const cred = await idWallet.issueCredential(
          issuerDID,
          claimRequest(userDID, 12),
          merklizeOpts
        );
        const parsed = W3CCredential.fromJSON(JSON.parse(JSON.stringify(cred)));
        const proof = parsed.getSignatureProof() as JubjubSignatureProof;
        const other = curve.name === BN254.name ? BLS12381 : BN254;

        await expect(
          parsed.verifyProof(proof.type, RESOLVER_URL, {
            credStatusResolverRegistry,
            merklizeOptions: merklizeOpts,
            curve: other
          })
        ).rejects.toThrow(
          `curve mismatch: ${other.name} was requested but the proof is on ${curve.name}`
        );
      });
    });
  }

  it('defines both suites in the embedded iden3proofs context', () => {
    const ctx = JSON.parse(VerifiableConstants.JSONLD_SCHEMA.IDEN3_PROOFS_DEFINITION_DOCUMENT)[
      '@context'
    ];
    for (const name of [ProofType.BJJSignature, ProofType.JJSignature]) {
      expect(ctx[name]['@id']).to.be.eq(
        `https://schema.iden3.io/core/jsonld/iden3proofs.jsonld#${name}`
      );
      expect(ctx[name]['@context']['@vocab']).to.be.eq(
        `https://schema.iden3.io/core/vocab/${name}.md#`
      );
    }
    // the two definitions differ only in those two identifiers
    expect(JSON.stringify(ctx[ProofType.JJSignature])).to.be.eq(
      JSON.stringify(ctx[ProofType.BJJSignature]).replaceAll('BJJSignature2021', 'JJSignature2026')
    );
  });
});
