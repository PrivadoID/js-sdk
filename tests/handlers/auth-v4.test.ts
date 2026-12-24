/**
 * iden3comm auth round trips over the V4 (BLS12-381) circuits.
 *
 * `tests/proofs/v4-e2e.test.ts` covers proof generation and verification through
 * `ProofService` directly. What this file adds is the iden3comm layer: an `AuthHandler`
 * packing an authorization response into a JWZ token whose auth proof is authV4 /
 * authV4-8-32, that token being unpacked and verified again, and the response's
 * credentialAtomicQueryV4 query proof being checked by the verifier.
 *
 * READ THIS BEFORE TRUSTING A GREEN RUN.
 *
 * `AuthHandler.handleAuthorizationRequest` cannot serve a V4 query request from the
 * wallet: finding the credential goes through `CredentialStorage.findCredentialsByQuery`,
 * which runs every stored credential through `W3CCredential.fromJSON`, and that parses
 * the issuer's claim signature as BabyJubJub unconditionally (the R20 limitation pinned
 * in v4-e2e.test.ts). Depending on the claim that parse either throws or SILENTLY yields a
 * credential with the wrong signature. The last test here pins that failure deliberately;
 * it asserts a FAILURE and must keep asserting it until the credential carries its curve.
 *
 * So the query round trips below hand the credential to the handler explicitly, through
 * `AuthHandler.handle`'s `credentials` option, and pack the response with the package
 * manager — the same two steps `handleAuthorizationRequest` performs internally, minus
 * the credential lookup it cannot do. The auth-only round trips do go through
 * `handleAuthorizationRequest` unchanged, because no credential is looked up there.
 *
 * Profiles are BN254-only and have no V4 counterpart: `generateProfileDID` hashes the
 * profile id with BN254 Poseidon whatever the identity's curve, so the V4 circuits'
 * `verifyCredentialSubjectProfile` cannot be satisfied. That is pinned here too.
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
  PROTOCOL_CONSTANTS,
  ProofService,
  W3CCredential,
  ZeroKnowledgeProofRequest,
  buildAccept,
  byteDecoder,
  byteEncoder,
  coreCurveFor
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

describe.runIf(haveV4).sequential('auth V4 (bls12381)', () => {
  let idWallet: IdentityWallet;
  let credWallet: ICredentialWallet;
  let dataStorage: IDataStorage;
  let proofService: ProofService;
  let packageMgr: IPackageManager;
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

  const claimRequest = (subjectDID: DID): CredentialRequest => ({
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
      id: 'http://rhs.example'
    }
  });

  const queryRequest = (): ZeroKnowledgeProofRequest => ({
    id: 1,
    circuitId: CircuitId.AtomicQueryV4,
    optional: false,
    query: {
      allowedIssuers: ['*'],
      type: 'KYCAgeCredential',
      context: V4_NON_MERKLIZED_CONTEXT,
      credentialSubject: { documentType: { $eq: 99 } }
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

  /**
   * What `handleAuthorizationRequest` does, with the credential handed in rather than
   * looked up: build the response (query proof included) and pack it as an authV4 JWZ.
   */
  const respondWithCredential = async (
    holderDID: DID,
    request: AuthorizationRequestMessage,
    authCircuitId: CircuitId,
    credential: W3CCredential
  ): Promise<{ authResponse: AuthorizationResponseMessage; token: string }> => {
    const authResponse = (await authHandler.handle(request, {
      senderDid: holderDID,
      mediaType: MediaType.ZKPMessage,
      credentials: new Map([[queryRequest().id.toString(), { credential }]])
    })) as unknown as AuthorizationResponseMessage;

    const token = byteDecoder.decode(
      await packageMgr.pack(
        MediaType.ZKPMessage,
        byteEncoder.encode(JSON.stringify(authResponse)),
        {
          senderDID: holderDID,
          provingMethodAlg: new ProvingMethodAlg('groth16', authCircuitId)
        }
      )
    );
    return { authResponse, token };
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
    const kms = registerKeyProvidersInMemoryKMS();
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

    profileDID = await idWallet.createProfile(userDID, 777, issuerDID.string());

    userCred = await idWallet.issueCredential(issuerDID, claimRequest(userDID), merklizeOpts);
    profileCred = await idWallet.issueCredential(issuerDID, claimRequest(profileDID), merklizeOpts);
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
      const req = authRequest([queryRequest()], acceptCircuit);
      const { authResponse, token } = await respondWithCredential(
        userDID,
        req,
        authCircuitId,
        userCred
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

  // Profiles are BN254-only, so the V3 profile flows have no V4 counterpart.
  // `generateProfileDID` (src/identity/common.ts) calls `Id.profileId` without a hash
  // argument, so the profile id is always Poseidon-BN254(genesisId, nonce), while the V4
  // circuits recompute it with BLS12-381 Poseidon — `verifyCredentialSubjectProfile`
  // therefore cannot be satisfied. This test asserts a FAILURE and must keep asserting it
  // until `generateProfileDID` takes the identity's curve. If it ever starts passing, the
  // limitation is gone and the test should be inverted, not deleted.
  it('a profile DID cannot be used with the V4 circuits', async () => {
    const userId = DID.idFromDID(userDID);
    // the wallet's profile id is the BN254 one, not the BLS12-381 one the circuit computes
    expect(DID.idFromDID(profileDID).bigInt()).to.be.eq(
      coreCurveFor(BN254).profileId(userId, 777n).bigInt()
    );
    expect(DID.idFromDID(profileDID).bigInt()).not.to.be.eq(
      coreCurveFor(BLS12381).profileId(userId, 777n).bigInt()
    );

    const req = authRequest([queryRequest()], AcceptAuthCircuits.AuthV4);
    await expect(
      respondWithCredential(profileDID, req, CircuitId.AuthV4, profileCred)
    ).rejects.toThrow(/verifyCredentialSubjectProfile/);
  });

  it('a tampered authorization response does not verify', async () => {
    const req = authRequest([queryRequest()], AcceptAuthCircuits.AuthV4);
    const { authResponse } = await respondWithCredential(userDID, req, CircuitId.AuthV4, userCred);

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

  // Pins the R20 limitation at the iden3comm layer. `handleAuthorizationRequest` looks the
  // credential up with `CredentialStorage.findCredentialsByQuery`, which rebuilds every
  // stored credential with `W3CCredential.fromJSON`; that parses the issuer's claim
  // signature as BabyJubJub regardless of curve, and a BLS12-381 signature is outside the
  // BabyJubJub field. This test asserts a FAILURE and must keep asserting it until the
  // credential format carries its curve. If it ever starts passing, the limitation is gone
  // and the test should be inverted, not deleted — and the query round trips above can then
  // go through `handleAuthorizationRequest` like the V2/V3 ones do.
  //
  // The limitation has two faces, and which one shows depends on the claim: the first 64
  // bytes of a BLS12-381 signature decompress to a point on the BabyJubJub curve for some
  // claims and not others. When they do not, `fromJSON` throws 'unpackSignature failed';
  // when they do, it SILENTLY returns a credential carrying a BabyJubJub signature that is
  // not the issuer's, and the corruption only surfaces later, in `inputsMarshal`. The
  // revocation nonce is pinned so the test always takes the second, quieter branch — the
  // worse of the two, and the one worth keeping in sight.
  it('a V4 query request cannot be served from the credential wallet', async () => {
    const req0 = claimRequest(userDID);
    const stored = await idWallet.issueCredential(
      issuerDID,
      { ...req0, revocationOpts: { ...req0.revocationOpts, nonce: 1000 } },
      merklizeOpts
    );
    await credWallet.save(stored);
    const req = authRequest([queryRequest()], AcceptAuthCircuits.AuthV4);

    // `jubjub-curves.ts` reads `.x` off the r8 point the BabyJubJub parse never produced
    await expect(
      authHandler.handleAuthorizationRequest(userDID, byteEncoder.encode(JSON.stringify(req)), {
        mediaType: MediaType.ZKPMessage,
        preferredAuthProvingMethod: new ProvingMethodAlg('groth16', CircuitId.AuthV4)
      })
    ).rejects.toThrow(/Cannot read properties of undefined/);
  });
});
