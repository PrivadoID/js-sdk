/**
 * The issuer's curve picks the claim-signature proof suite, and the suite's type is the
 * only thing that says which curve the 64 compressed signature bytes belong to: both
 * curves compress to the same length, and a BLS12-381 signature decompresses as a
 * BabyJubJub point often enough that no range check on the bytes could tell them apart.
 *
 * None of this needs circuit artifacts, so unlike tests/proofs/v4-e2e.test.ts it always
 * runs.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { Blockchain, DID, DidMethod, NetworkId } from '@iden3/js-iden3-core';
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
    const resolvers = new CredentialStatusResolverRegistry();
    resolvers.register(
      CredentialStatusType.Iden3ReverseSparseMerkleTreeProof,
      new LocalTreeRevocationResolver(() => idWallet)
    );
    credWallet = new CredentialWallet(dataStorage, resolvers);
    kms = registerKeyProvidersInMemoryKMS();
    idWallet = new IdentityWallet(kms, dataStorage, credWallet);
    merklizeOpts = { documentLoader: schemaLoaderForTests() };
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
