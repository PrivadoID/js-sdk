/**
 * iden3comm auth round trips over the V4 (BLS12-381) circuits.
 *
 * `tests/proofs/v4-e2e.test.ts` covers proof generation and verification through
 * `ProofService` directly. What this file adds is the iden3comm layer: an `AuthHandler`
 * packing an authorization response into a JWZ token whose auth proof is authV4 /
 * authV4-8-32, that token being unpacked and verified again, and the response's
 * credentialAtomicQueryV4 query proof being checked by the verifier.
 *
 * Everything here runs through `AuthHandler.handleAuthorizationRequest`, credential lookup
 * included. That lookup goes through `CredentialStorage.findCredentialsByQuery`, which rebuilds
 * every stored credential with `W3CCredential.fromJSON`; it serves V4 credentials because a
 * BLS12-381 issuer's claim signature now travels as a `JJSignature2026` proof, whose type says
 * which curve to read it on.
 *
 * Profiles work on V4: `generateProfileDID` hashes the profile id on the identity's own curve,
 * which is what the V4 circuits' `verifyCredentialSubjectProfile` recomputes.
 *
 * Three further constraints shape everything here and are not worked around:
 *
 *  - Off-chain V4 auth only works against an EMPTY GIST. `inputs-generator` feeds a GIST
 *    proof into the authV4 witness; the deployed GIST contract is BN254 while authV4
 *    hashes with BLS12-381 Poseidon, so real sibling hashes cannot reproduce the root.
 *    An empty tree's all-zero non-inclusion proof is valid under any curve, which is why
 *    `V4_STATE_STORAGE` is used instead of `MOCK_STATE_STORAGE`.
 *  - Merklized V4 credentials cannot be proven (@iden3/js-jsonld-merklization hashes with
 *    BN254 Poseidon), so the query credential uses the non-merklized KYC schema.
 *  - `PubSignalsVerifier` has no genesis fallback, so `V4_STATE_STORAGE` acknowledges the
 *    issuer's state the way `MOCK_STATE_STORAGE` does for the BN254 test identities.
 *
 * The circuit artifacts come from `node scripts/fetch-v4-circuits.mjs` and are gitignored,
 * so the suite skips when they are absent.
 */
import { existsSync } from 'fs';
import path from 'path';
import { beforeAll, describe, expect, it } from 'vitest';
import { Blockchain, DID, DidMethod, NetworkId } from '@iden3/js-iden3-core';
import { Options } from '@iden3/js-jsonld-merklization';
import { ProvingMethodAlg, Token } from '@iden3/js-jwz';
import * as uuid from 'uuid';
import {
  AuthHandler,
  AuthorizationRequestMessage,
  AuthorizationRequestMessageBody,
  AuthorizationResponseMessage,
  BLS12381,
  BN254,
  CircuitId,
  CredentialRequest,
  CredentialStatusResolverRegistry,
  CredentialStatusType,
  CredentialWallet,
  FSCircuitStorage,
  ICredentialWallet,
  IDataStorage,
  IPackageManager,
  IdentityCreationOptions,
  IdentityWallet,
  JJSignatureProof2026,
  JUBJUB_BLS12381,
  KMS,
  PROTOCOL_CONSTANTS,
  ProofService,
  ProofType,
  W3CCredential,
  ZeroKnowledgeProofRequest,
  buildAccept,
  byteDecoder,
  byteEncoder,
  coreCurveFor,
  getKMSIdByAuthCredential,
  poseidonForCurve
} from '../../src';
import { AcceptAuthCircuits, MediaType, ProtocolVersion } from '../../src/iden3comm/constants';
import {
  LocalTreeRevocationResolver,
  TEST_VERIFICATION_OPTS,
  V4_NON_MERKLIZED_CONTEXT,
  V4_NON_MERKLIZED_SCHEMA,
  V4_SEED_ISSUER,
  V4_SEED_USER,
  V4_STATE_STORAGE,
  getInMemoryDataStorage,
  getPackageMgrV4,
  registerKeyProvidersInMemoryKMS
} from '../helpers';
import { schemaLoaderForTests } from '../mocks/schema';

const TESTDATA = path.join(__dirname, '../proofs/testdata');
const haveV4 = existsSync(path.join(TESTDATA, 'authV4', 'circuit_final.zkey'));

const AUTH_CIRCUITS: [CircuitId, AcceptAuthCircuits][] = [
  [CircuitId.AuthV4, AcceptAuthCircuits.AuthV4],
  [CircuitId.AuthV4_8_32, AcceptAuthCircuits.AuthV4_8_32]
];

/** the subversion `credentialAtomicQueryV4` routes to for the shallow trees a test builds */
const QUERY_V4_SUBVERSION = 'credentialAtomicQueryV4-16-16-64';

const PROFILE_NONCE = 777;
/** `documentType` of the credential issued to the profile DID, and of nothing else */
const PROFILE_DOCUMENT_TYPE = 42;

describe.runIf(haveV4).sequential('auth V4 (bls12381)', () => {
  let idWallet: IdentityWallet;
  let credWallet: ICredentialWallet;
  let dataStorage: IDataStorage;
  let proofService: ProofService;
  let packageMgr: IPackageManager;
  let kms: KMS;
  let authHandler: AuthHandler;
  let userDID: DID;
  let issuerDID: DID;
  let profileDID: DID;
  let userCred: W3CCredential;
  let profileCred: W3CCredential;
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

  // `documentType` is what tells the credentials apart in the wallet: the profile flow asks for
  // its own value, so the lookup can only return the credential issued to the profile DID
  const claimRequest = (subjectDID: DID, documentType = 99): CredentialRequest => ({
    credentialSchema: V4_NON_MERKLIZED_SCHEMA,
    type: 'KYCAgeCredential',
    credentialSubject: {
      id: subjectDID.string(),
      birthday: 19960424,
      documentType
    },
    expiration: 2793526400,
    revocationOpts: {
      type: CredentialStatusType.Iden3ReverseSparseMerkleTreeProof,
      id: 'http://rhs.example'
    }
  });

  const queryRequest = (documentType = 99): ZeroKnowledgeProofRequest => ({
    id: 1,
    circuitId: CircuitId.AtomicQueryV4,
    optional: false,
    query: {
      allowedIssuers: ['*'],
      type: 'KYCAgeCredential',
      context: V4_NON_MERKLIZED_CONTEXT,
      credentialSubject: { documentType: { $eq: documentType } }
    }
  });

  const authRequest = (
    scope: ZeroKnowledgeProofRequest[],
    acceptCircuit: AcceptAuthCircuits
  ): AuthorizationRequestMessage => {
    const body: AuthorizationRequestMessageBody = {
      callbackUrl: 'http://localhost:8080/callback?id=1234442-123123-123123',
      reason: 'reason',
      message: 'message',
      scope,
      accept: buildAccept([
        {
          protocolVersion: ProtocolVersion.V1,
          env: MediaType.ZKPMessage,
          circuits: [acceptCircuit]
        }
      ])
    };
    const id = uuid.v4();
    return {
      id,
      typ: PROTOCOL_CONSTANTS.MediaType.PlainMessage,
      type: PROTOCOL_CONSTANTS.PROTOCOL_MESSAGE_TYPE.AUTHORIZATION_REQUEST_MESSAGE_TYPE,
      thid: id,
      body,
      from: issuerDID.string()
    };
  };

  beforeAll(async () => {
    const circuitStorage = new FSCircuitStorage({ dirname: TESTDATA });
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
    proofService = new ProofService(
      idWallet,
      credWallet,
      circuitStorage,
      V4_STATE_STORAGE,
      merklizeOpts
    );

    packageMgr = await getPackageMgrV4(
      [
        await circuitStorage.loadCircuitData(CircuitId.AuthV4),
        await circuitStorage.loadCircuitData(CircuitId.AuthV4_8_32)
      ],
      [
        {
          circuitId: CircuitId.AuthV4,
          prepareFunc: proofService.generateAuthInputs.bind(proofService)
        },
        {
          circuitId: CircuitId.AuthV4_8_32,
          prepareFunc: proofService.generateAuthInputs.bind(proofService)
        }
      ],
      proofService.verifyState.bind(proofService)
    );
    authHandler = new AuthHandler(packageMgr, proofService);

    const user = await idWallet.createIdentity({
      ...identityOpts,
      seed: V4_SEED_USER,
      curve: BLS12381
    });
    const issuer = await idWallet.createIdentity({
      ...identityOpts,
      seed: V4_SEED_ISSUER,
      curve: BLS12381
    });
    userDID = user.did;
    issuerDID = issuer.did;

    // both identities really do sit outside the BN254 field, so nothing here would also
    // have passed on a BN254 build
    for (const { credential } of [user, issuer]) {
      expect(BigInt(credential.credentialSubject.x as string)).toBeGreaterThanOrEqual(
        BN254.modulus
      );
      expect(BigInt(credential.credentialSubject.y as string)).toBeGreaterThanOrEqual(
        BN254.modulus
      );
    }

    profileDID = await idWallet.createProfile(userDID, PROFILE_NONCE, issuerDID.string());

    // both credentials are looked up out of the wallet by the handler; they are told apart by
    // `documentType`, so the profile query cannot accidentally be answered with `userCred`
    userCred = await idWallet.issueCredential(issuerDID, claimRequest(userDID), merklizeOpts);
    profileCred = await idWallet.issueCredential(
      issuerDID,
      claimRequest(profileDID, PROFILE_DOCUMENT_TYPE),
      merklizeOpts
    );
    await credWallet.saveAll([userCred, profileCred]);
  });

  for (const [authCircuitId, acceptCircuit] of AUTH_CIRCUITS) {
    it(`auth-only round trip with ${authCircuitId}`, async () => {
      // no scope: the whole flow runs through the public handler entry point, because
      // nothing has to be read back out of the credential wallet
      const req = authRequest([], acceptCircuit);
      const authRes = await authHandler.handleAuthorizationRequest(
        userDID,
        byteEncoder.encode(JSON.stringify(req)),
        {
          mediaType: MediaType.ZKPMessage,
          preferredAuthProvingMethod: new ProvingMethodAlg('groth16', authCircuitId)
        }
      );

      // the JWZ really is wrapped in the requested V4 auth circuit
      const token = await Token.parse(authRes.token);
      expect(token.circuitId).to.be.eq(authCircuitId);
      expect(token.alg).to.be.eq('groth16');

      // and it unpacks again: groth16 verification of the authV4 proof, the GIST state
      // check and the sender/challenge binding all run inside `unpack`
      const unpacked = await packageMgr.unpack(byteEncoder.encode(authRes.token));
      expect(unpacked.unpackedMessage.id).to.be.eq(authRes.authResponse.id);
      expect(unpacked.unpackedMessage.from).to.be.eq(userDID.string());
      expect(unpacked.unpackedMediaType).to.be.eq(MediaType.ZKPMessage);

      const { response } = await authHandler.handleAuthorizationResponse(
        authRes.authResponse,
        req,
        TEST_VERIFICATION_OPTS
      );
      expect(response.body.scope).to.have.lengthOf(0);
    });

    it(`auth round trip with ${authCircuitId} and ${CircuitId.AtomicQueryV4}`, async () => {
      // the credential is found in the wallet, not handed in: `findCredentialsByQuery`
      // rebuilds it from JSON on the way out, which is the step V4 used to fall over on
      const req = authRequest([queryRequest()], acceptCircuit);
      const { authResponse, token } = await authHandler.handleAuthorizationRequest(
        userDID,
        byteEncoder.encode(JSON.stringify(req)),
        {
          mediaType: MediaType.ZKPMessage,
          preferredAuthProvingMethod: new ProvingMethodAlg('groth16', authCircuitId)
        }
      );

      const parsed = await Token.parse(token);
      expect(parsed.circuitId).to.be.eq(authCircuitId);

      const unpacked = await packageMgr.unpack(byteEncoder.encode(token));
      expect(unpacked.unpackedMessage.id).to.be.eq(authResponse.id);
      expect(unpacked.unpackedMessage.from).to.be.eq(userDID.string());

      const { response } = await authHandler.handleAuthorizationResponse(
        authResponse,
        req,
        TEST_VERIFICATION_OPTS
      );
      expect(response.body.scope).to.have.lengthOf(1);
      expect(response.body.scope[0].circuitId).to.be.eq(QUERY_V4_SUBVERSION);
    });
  }

  // The V4 circuits recompute the profile id with BLS12-381 Poseidon, so the wallet has to
  // derive it the same way. It used to hash with BN254 Poseidon whatever the identity's curve,
  // and `verifyCredentialSubjectProfile` could not be satisfied at all.
  it('a profile DID is hashed on the identity curve', () => {
    const userId = DID.idFromDID(userDID);
    expect(DID.idFromDID(profileDID).bigInt()).to.be.eq(
      coreCurveFor(BLS12381).profileId(userId, BigInt(PROFILE_NONCE)).bigInt()
    );
    expect(DID.idFromDID(profileDID).bigInt()).not.to.be.eq(
      coreCurveFor(BN254).profileId(userId, BigInt(PROFILE_NONCE)).bigInt()
    );
  });

  it(`auth round trip as a profile DID with ${CircuitId.AuthV4} and ${CircuitId.AtomicQueryV4}`, async () => {
    // the profile DID is both the sender and the credential's subject, so `profileNonce` and
    // `claimSubjectProfileNonce` are both 777 in the witness: authV4 derives the sender's
    // userID from the first, credentialAtomicQueryV4 checks the subject slot against the second
    const req = authRequest([queryRequest(PROFILE_DOCUMENT_TYPE)], AcceptAuthCircuits.AuthV4);
    const { authResponse, token } = await authHandler.handleAuthorizationRequest(
      profileDID,
      byteEncoder.encode(JSON.stringify(req)),
      {
        mediaType: MediaType.ZKPMessage,
        preferredAuthProvingMethod: new ProvingMethodAlg('groth16', CircuitId.AuthV4)
      }
    );

    // the response speaks as the profile, never as the genesis identity behind it
    expect(authResponse.from).to.be.eq(profileDID.string());
    expect(authResponse.from).not.to.be.eq(userDID.string());

    const unpacked = await packageMgr.unpack(byteEncoder.encode(token));
    expect(unpacked.unpackedMessage.from).to.be.eq(profileDID.string());

    const { response } = await authHandler.handleAuthorizationResponse(
      authResponse,
      req,
      TEST_VERIFICATION_OPTS
    );
    expect(response.body.scope).to.have.lengthOf(1);
    expect(response.body.scope[0].circuitId).to.be.eq(QUERY_V4_SUBVERSION);

    // the proof really is over the credential issued to the profile, not the one issued to
    // the genesis DID
    expect(profileCred.credentialSubject.id).to.be.eq(profileDID.string());
    expect(userCred.credentialSubject.id).to.be.eq(userDID.string());
  });

  it('a tampered authorization response does not verify', async () => {
    const req = authRequest([queryRequest()], AcceptAuthCircuits.AuthV4);
    const { authResponse } = await authHandler.handleAuthorizationRequest(
      userDID,
      byteEncoder.encode(JSON.stringify(req)),
      {
        mediaType: MediaType.ZKPMessage,
        preferredAuthProvingMethod: new ProvingMethodAlg('groth16', CircuitId.AuthV4)
      }
    );

    // the unmodified response verifies, so the rejection below is the tampering and
    // nothing else
    await authHandler.handleAuthorizationResponse(authResponse, req, TEST_VERIFICATION_OPTS);

    const tampered = JSON.parse(JSON.stringify(authResponse)) as AuthorizationResponseMessage;
    const pubSignals = tampered.body.scope[0].pub_signals;
    pubSignals[0] = (BigInt(pubSignals[0]) + 1n).toString();
    expect(pubSignals[0]).not.to.be.eq(authResponse.body.scope[0].pub_signals[0]);

    await expect(
      authHandler.handleAuthorizationResponse(tampered, req, TEST_VERIFICATION_OPTS)
    ).rejects.toThrow(/is not valid/);
  });

  it('a tampered JWZ token does not unpack', async () => {
    const req = authRequest([], AcceptAuthCircuits.AuthV4);
    const authRes = await authHandler.handleAuthorizationRequest(
      userDID,
      byteEncoder.encode(JSON.stringify(req)),
      {
        mediaType: MediaType.ZKPMessage,
        preferredAuthProvingMethod: new ProvingMethodAlg('groth16', CircuitId.AuthV4)
      }
    );

    // rewrite the signed payload, leaving the authV4 proof untouched: the proof still
    // verifies, but the challenge it commits to no longer hashes this payload
    const [header, payload, proof] = authRes.token.split('.');
    const body = JSON.parse(byteDecoder.decode(Buffer.from(payload, 'base64url')));
    body.body.message = 'tampered';
    const forged = [
      header,
      Buffer.from(byteEncoder.encode(JSON.stringify(body))).toString('base64url'),
      proof
    ].join('.');
    expect(forged).not.to.be.eq(authRes.token);

    // js-jwz rejects it while verifying the token, before the packer's own sender check
    await expect(packageMgr.unpack(byteEncoder.encode(forged))).rejects.toThrow(
      'challenge is not equal to message hash'
    );
  });

  // The lookup the query round trips above depend on, asserted on its own so a failure
  // there is not mistaken for a proving failure. `findCredentialsByQuery` rebuilds every
  // stored credential with `W3CCredential.fromJSON`; before the credential carried its
  // curve this either threw 'unpackSignature failed' or, worse, silently returned a
  // BabyJubJub signature that was not the issuer's.
  it('a V4 credential comes back out of the credential wallet intact', async () => {
    const [found] = await credWallet.findByQuery({
      allowedIssuers: ['*'],
      type: 'KYCAgeCredential',
      context: V4_NON_MERKLIZED_CONTEXT,
      credentialSubjectId: userDID.string()
    });
    expect(found).toBeDefined();
    // not the object that was saved: the wallet serialized and re-parsed it
    expect(found).not.to.be.eq(userCred);
    expect(JSON.stringify(found)).to.be.eq(JSON.stringify(userCred));

    const sigProof = found.getSignatureProof() as JJSignatureProof2026;
    expect(sigProof).toBeInstanceOf(JJSignatureProof2026);
    expect(sigProof.type).to.be.eq(ProofType.JJSignature);
    const issuerAuth = await credWallet.getAuthBJJCredential(issuerDID);
    const pubKey = JUBJUB_BLS12381.publicKeyFromHex(
      await kms.publicKey(getKMSIdByAuthCredential(issuerAuth, BLS12381))
    );
    const { hi, hv } = coreCurveFor(BLS12381).hiHv(sigProof.coreClaim);
    expect(
      pubKey.verifyPoseidon(poseidonForCurve(BLS12381).hash([hi, hv]), sigProof.signature)
    ).to.be.eq(true);
  });
});
