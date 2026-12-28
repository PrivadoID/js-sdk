/**
 * End-to-end V4 (BLS12-381) proof generation against the real proving keys.
 *
 * A BLS12-381 issuer signs the core claim with a Jubjub key, and the credential says so:
 * the proof suite is `JJSignature2026`, not `BJJSignature2021`, and that type is what tells
 * a reader which curve to parse the 64 compressed signature bytes on. The round-trip tests
 * below cover the JSON boundary the credential-circuit tests here do not reach on their own
 * (`InMemoryDataSource.save` stores the live object by reference, so nothing is ever
 * re-parsed), including generating a proof from a credential read back out of JSON.
 *
 * Merklized credentials on V4 are still out of scope: `toCoreClaim` takes its merklized root
 * from @iden3/js-jsonld-merklization, which hashes with BN254 Poseidon. That failure is
 * pinned here too, for the same reason — so nobody has to rediscover it.
 *
 * The artifacts come from `node scripts/fetch-v4-circuits.mjs` and are gitignored, so
 * the suite skips when they are absent.
 */
import { existsSync } from 'fs';
import path from 'path';
import { beforeAll, describe, expect, it } from 'vitest';
import { Blockchain, DID, DidMethod, MerklizedRootPosition, NetworkId } from '@iden3/js-iden3-core';
import { Hash, Proof, rootFromProof } from '@iden3/js-merkletree';
import { BLS12381 as MT_BLS12381 } from '@iden3/js-merkletree/bls12381';
import { Options } from '@iden3/js-jsonld-merklization';
import {
  AtomicQueryV3OnChainPubSignals,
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
  IdentityCreationOptions,
  IdentityWallet,
  JUBJUB_BLS12381,
  JJSignatureProof2026,
  KMS,
  ProofService,
  ProofType,
  W3CCredential,
  ZeroKnowledgeProofRequest,
  coreCurveFor,
  type Curve,
  byteEncoder,
  getKMSIdByAuthCredential,
  poseidonForCurve
} from '../../src';
import {
  registerKeyProvidersInMemoryKMS,
  getInMemoryDataStorage,
  LocalTreeRevocationResolver,
  V4_NON_MERKLIZED_CONTEXT,
  V4_NON_MERKLIZED_SCHEMA,
  V4_SEED_ISSUER as ISSUER_SEED,
  V4_SEED_USER as USER_SEED,
  V4_STATE_STORAGE
} from '../helpers';
import { schemaLoaderForTests } from '../mocks/schema';

const TESTDATA = path.join(__dirname, './testdata');
const haveV4 = existsSync(path.join(TESTDATA, 'authV4', 'circuit_final.zkey'));
const haveV4OnChain = [
  'credentialAtomicQueryV4OnChain',
  'credentialAtomicQueryV4OnChain-16-16-64-16-32'
].every((id) => existsSync(path.join(TESTDATA, id, 'circuit_final.zkey')));

const NON_MERKLIZED_SCHEMA = V4_NON_MERKLIZED_SCHEMA;
const NON_MERKLIZED_CONTEXT = V4_NON_MERKLIZED_CONTEXT;

describe.runIf(haveV4).sequential('V4 end to end', () => {
  let idWallet: IdentityWallet;
  let credWallet: ICredentialWallet;
  let dataStorage: IDataStorage;
  let proofService: ProofService;
  let kms: KMS;
  let userDID: DID;
  let issuerDID: DID;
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

  // `nonce` is optional on purpose: left out, `issueCredential` picks a random revocation
  // nonce, which is what every test here but the two JSON round-trip ones wants. Those two
  // pin it, because the nonce goes into the core claim and so decides the issuer signature
  // bytes — see the comment above them.
  const claimRequest = (nonce?: number): CredentialRequest => ({
    credentialSchema: NON_MERKLIZED_SCHEMA,
    type: 'KYCAgeCredential',
    credentialSubject: {
      id: userDID.string(),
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

    const user = await idWallet.createIdentity({
      ...identityOpts,
      seed: USER_SEED,
      curve: BLS12381
    });
    const issuer = await idWallet.createIdentity({
      ...identityOpts,
      seed: ISSUER_SEED,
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
  });

  for (const circuitId of [CircuitId.AuthV4, CircuitId.AuthV4_8_32]) {
    it(`generates and verifies an ${circuitId} proof`, async () => {
      const res = await proofService.generateProof(
        { id: 1, circuitId, params: { challenge: '12345678901234567890' } },
        userDID
      );
      expect(res.circuitId).toBe(circuitId);
      expect(
        await proofService.verifyProof(
          { proof: res.proof, pub_signals: res.pub_signals },
          circuitId
        )
      ).toBe(true);

      // the verification really is checking something: one altered public signal fails it
      const tampered = [...res.pub_signals];
      tampered[0] = '1';
      expect(tampered[0]).not.toBe(res.pub_signals[0]);
      expect(
        await proofService.verifyProof({ proof: res.proof, pub_signals: tampered }, circuitId)
      ).toBe(false);
    });
  }

  it('generates and verifies a credentialAtomicQueryV4 proof (credentialAtomicQueryV4-16-16-64)', async () => {
    const cred = await idWallet.issueCredential(issuerDID, claimRequest(), merklizeOpts);
    await credWallet.save(cred);

    const proofReq: ZeroKnowledgeProofRequest = {
      id: 1,
      circuitId: CircuitId.AtomicQueryV4,
      optional: false,
      query: {
        allowedIssuers: ['*'],
        type: 'KYCAgeCredential',
        context: NON_MERKLIZED_CONTEXT,
        credentialSubject: { documentType: { $eq: 99 } }
      }
    };

    const res = await proofService.generateProof(proofReq, userDID, {
      credential: cred,
      skipRevocation: true
    });
    // every merkle proof here is shallow, so the request routes to the 16-16-64 subversion.
    // The 64-level `credentialAtomicQueryV4` key is only reached by trees deeper than 15,
    // which `generateProof` cannot be made to produce in a test.
    expect(res.circuitId).toBe('credentialAtomicQueryV4-16-16-64');
    expect(
      await proofService.verifyProof(
        { proof: res.proof, pub_signals: res.pub_signals },
        res.circuitId as CircuitId
      )
    ).toBe(true);
  });

  for (const [queryCount, expectedCircuit] of [
    [3, 'linkedMultiQuery3V2'],
    [5, 'linkedMultiQuery5V2'],
    [8, 'linkedMultiQueryV2']
  ] as [number, string][]) {
    it(`generates and verifies a ${queryCount}-query linkedMultiQueryV2 proof (${expectedCircuit})`, async () => {
      const cred = await idWallet.issueCredential(issuerDID, claimRequest(), merklizeOpts);
      await credWallet.save(cred);

      // the non-merklized schema has only two fields, so the query count is made up with
      // several operators per field — each operator is one query to the circuit
      const predicates: [string, string, number][] = [
        ['documentType', '$eq', 99],
        ['documentType', '$gt', 1],
        ['documentType', '$lt', 1000],
        ['documentType', '$ne', 1],
        ['birthday', '$eq', 19960424],
        ['birthday', '$gt', 1],
        ['birthday', '$lt', 99999999],
        ['birthday', '$ne', 1]
      ];
      const credentialSubject: Record<string, Record<string, number>> = {};
      for (const [field, operator, value] of predicates.slice(0, queryCount)) {
        credentialSubject[field] = { ...credentialSubject[field], [operator]: value };
      }

      const proofReq: ZeroKnowledgeProofRequest = {
        id: 1,
        circuitId: CircuitId.LinkedMultiQueryV2,
        optional: false,
        query: {
          groupId: 1,
          allowedIssuers: ['*'],
          type: 'KYCAgeCredential',
          context: NON_MERKLIZED_CONTEXT,
          credentialSubject
        }
      };

      const res = await proofService.generateProof(proofReq, userDID, {
        credential: cred,
        skipRevocation: true,
        linkNonce: 1n
      });
      expect(res.circuitId).toBe(expectedCircuit);
      expect(
        await proofService.verifyProof(
          { proof: res.proof, pub_signals: res.pub_signals },
          res.circuitId as CircuitId
        )
      ).toBe(true);
    });
  }

  // The GIST depth picks the circuit: more than 31 siblings do not fit the 32 level
  // subversion. The siblings are the largest BLS12-381 field elements, far above the BN254
  // modulus, so a GIST proof read on BN254 anywhere on the way would throw.
  for (const [gistDepth, expectedCircuit] of [
    [0, 'credentialAtomicQueryV4OnChain-16-16-64-16-32'],
    [34, 'credentialAtomicQueryV4OnChain']
  ] as [number, string][]) {
    it.runIf(haveV4OnChain)(`generates and verifies a ${expectedCircuit} proof`, async () => {
      const cred = await idWallet.issueCredential(issuerDID, claimRequest(), merklizeOpts);
      await credWallet.save(cred);

      // a proof that the user is not in the GIST yet, as for any genesis identity
      const userId = DID.idFromDID(userDID).bigInt();
      const siblings = Array.from(
        { length: gistDepth },
        (_, i) => BLS12381.modulus - BigInt(i + 1)
      );
      const gistRoot = await rootFromProof(
        new Proof({
          siblings: siblings.map((s) => Hash.fromBigInt(s, MT_BLS12381)),
          nodeAux: undefined,
          existence: false
        }),
        poseidonForCurve(BLS12381).hash([userId]),
        0n,
        MT_BLS12381
      );
      const service = new ProofService(
        idWallet,
        credWallet,
        new FSCircuitStorage({ dirname: TESTDATA }),
        {
          ...V4_STATE_STORAGE,
          getGISTProof: async () => ({
            ...(await V4_STATE_STORAGE.getGISTProof(userId)),
            root: gistRoot.bigInt(),
            siblings
          })
        },
        merklizeOpts
      );

      const res = await service.generateProof(
        {
          id: 1,
          circuitId: CircuitId.AtomicQueryV4OnChain,
          query: {
            allowedIssuers: ['*'],
            type: 'KYCAgeCredential',
            context: NON_MERKLIZED_CONTEXT,
            credentialSubject: { documentType: { $eq: 99 } }
          }
        },
        userDID,
        { credential: cred, skipRevocation: false, challenge: 12345n }
      );
      expect(res.circuitId).toBe(expectedCircuit);
      expect(await service.verifyProof(res, res.circuitId as CircuitId)).toBe(true);

      const signals = new AtomicQueryV3OnChainPubSignals({ curve: BLS12381 }).pubSignalsUnmarshal(
        byteEncoder.encode(JSON.stringify(res.pub_signals))
      );
      expect(signals.userID.bigInt()).toBe(userId);
      expect(signals.issuerID.string()).toBe(DID.idFromDID(issuerDID).string());
      expect(signals.gistRoot.bigInt()).toBe(gistRoot.bigInt());
      expect(signals.challenge).toBe(12345n);
      expect(signals.isBJJAuthEnabled).toBe(1);

      const tampered = [...res.pub_signals];
      tampered[8] = '1';
      expect(
        await service.verifyProof(
          { proof: res.proof, pub_signals: tampered },
          res.circuitId as CircuitId
        )
      ).toBe(false);
    });
  }

  // Merklized credentials are out of scope on V4, and this pins why rather than leaving it
  // to a comment: `toCoreClaim` takes the merklized root from @iden3/js-jsonld-merklization,
  // which hashes with BN254 Poseidon, so the claim-path SMT the BLS12-381 circuit checks
  // cannot be satisfied and witness generation asserts. Fixing it needs a curve-aware
  // merklizer, which is outside this plan. This test asserts a FAILURE: if it ever stops
  // throwing, the limitation is gone and the test should be inverted, not deleted.
  it('a merklized V4 credential cannot produce a proof', async () => {
    const req: CredentialRequest = {
      credentialSchema:
        'https://raw.githubusercontent.com/iden3/claim-schema-vocab/main/schemas/json/KYCAgeCredential-v4.json',
      type: 'KYCAgeCredential',
      credentialSubject: { id: userDID.string(), birthday: 19960424, documentType: 99 },
      expiration: 2793526400,
      revocationOpts: {
        type: CredentialStatusType.Iden3ReverseSparseMerkleTreeProof,
        id: 'http://rhs.example'
      }
    };
    const cred = await idWallet.issueCredential(issuerDID, req, merklizeOpts);
    const coreClaim = await idWallet.getCoreClaimFromCredential(cred);
    // the credential really is merklized, so the BN254 root is in a slot the circuit reads
    expect(coreClaim.getMerklizedPosition()).not.toBe(MerklizedRootPosition.None);

    await expect(
      proofService.generateProof(
        {
          id: 1,
          circuitId: CircuitId.AtomicQueryV4,
          query: {
            allowedIssuers: ['*'],
            type: 'KYCAgeCredential',
            context:
              'https://raw.githubusercontent.com/iden3/claim-schema-vocab/main/schemas/json-ld/kyc-v4.jsonld',
            credentialSubject: { documentType: { $eq: 99 } }
          }
        },
        userDID,
        { credential: cred, skipRevocation: true }
      )
      // the claim-path SMT inside the query processor, not the revocation-path one
    ).rejects.toThrow(/SMTVerifier[\s\S]*ProcessQueryWithModifiers/);
  });

  // A V4 credential survives a JSON round trip, and this is where that is pinned.
  //
  // It did not, until the credential started carrying its curve. `BJJSignatureProof2021`
  // parsed the issuer's claim signature with the BabyJubJub class whatever curve the issuer
  // signed on, and a BLS12-381 signature compresses to 64 bytes in the very same layout —
  // 32 bytes of packed R8 then S — so nothing failed on length. It failed, or did not, on
  // whether those first 32 bytes happened to decompress to a point of the *BabyJubJub*
  // curve: for some claims it threw `unpackSignature failed`, and for others it SILENTLY
  // returned a credential carrying a signature that was not the issuer's.
  //
  // A BLS12-381 issuer now produces a `JJSignatureProof2026` instead, whose `type` tells
  // `W3CCredential.fromJSON` which curve to read the signature on. Both former failure
  // branches are still exercised below, at the same two pinned nonces.
  //
  // THE PINNED REVOCATION NONCES ARE LOAD-BEARING. `issueCredential` picks a random
  // revocation nonce when none is given; the nonce goes into the core claim, so the claim
  // digest and the issuer's (deterministic) signature over it change with every run. Over
  // nonces 0..39 with the V4_SEED_* identities, 11 of 40 produced signature bytes that also
  // decompressed on BabyJubJub. Nonce 0 is one that did not — the branch that used to throw;
  // nonce 5 is one that did — the silent branch, the dangerous one. Both are stable because
  // every input to the signature is derived from the fixed seeds.
  const ROUND_TRIP_NONCE_FORMERLY_THREW = 0;
  const ROUND_TRIP_NONCE_FORMERLY_CORRUPTED = 5;

  for (const [branch, nonce] of [
    ['bytes that are not a BabyJubJub point', ROUND_TRIP_NONCE_FORMERLY_THREW],
    ['bytes that are also a BabyJubJub point', ROUND_TRIP_NONCE_FORMERLY_CORRUPTED]
  ] as [string, number][]) {
    it(`a V4 credential survives a JSON round trip: ${branch}`, async () => {
      const cred = await idWallet.issueCredential(issuerDID, claimRequest(nonce), merklizeOpts);

      // the issuer is on BLS12-381, so the suite it emits is the BLS12-381 one
      const issued = cred.getSignatureProof();
      expect(issued).toBeInstanceOf(JJSignatureProof2026);
      expect(issued?.type).toBe(ProofType.JJSignature);
      expect(cred.getBJJSignature2021Proof()).toBeUndefined();
      const [issuedR8x, issuedR8y, issuedS] = JUBJUB_BLS12381.r8s(
        (issued as JJSignatureProof2026).signature
      );

      const json = JSON.parse(JSON.stringify(cred));
      expect(json.proof[0].type).toBe('JJSignature2026');

      const restored = W3CCredential.fromJSON(json);
      const roundTripped = restored.getSignatureProof();
      expect(roundTripped).toBeInstanceOf(JJSignatureProof2026);

      // the same point and scalar came back, not a different point with the same y
      const [restoredR8x, restoredR8y, restoredS] = JUBJUB_BLS12381.r8s(
        (roundTripped as JJSignatureProof2026).signature
      );
      expect(restoredR8x).toBe(issuedR8x);
      expect(restoredR8y).toBe(issuedR8y);
      expect(restoredS).toBe(issuedS);

      // and it is still the issuer's signature: their BLS12-381 key accepts it over the
      // digest of the round-tripped claim, which is itself unchanged
      const issuerAuth = await credWallet.getAuthBJJCredential(issuerDID);
      const pubKey = JUBJUB_BLS12381.publicKeyFromHex(
        await kms.publicKey(getKMSIdByAuthCredential(issuerAuth, BLS12381))
      );
      expect((roundTripped as JJSignatureProof2026).coreClaim.hex()).toBe(
        (issued as JJSignatureProof2026).coreClaim.hex()
      );
      const { hi, hv } = coreCurveFor(BLS12381).hiHv(
        (roundTripped as JJSignatureProof2026).coreClaim
      );
      const digest = poseidonForCurve(BLS12381).hash([hi, hv]);
      expect(pubKey.verifyPoseidon(digest, (roundTripped as JJSignatureProof2026).signature)).toBe(
        true
      );

      // the whole credential really did survive, not just the signature
      expect(JSON.stringify(restored)).toBe(JSON.stringify(cred));
    });
  }

  it('a round-tripped V4 credential still produces a credentialAtomicQueryV4 proof', async () => {
    const cred = await idWallet.issueCredential(
      issuerDID,
      claimRequest(ROUND_TRIP_NONCE_FORMERLY_CORRUPTED + 1),
      merklizeOpts
    );
    // the credential as a wallet would read it back off disk, not the live object
    const restored = W3CCredential.fromJSON(JSON.parse(JSON.stringify(cred)));

    const res = await proofService.generateProof(
      {
        id: 1,
        circuitId: CircuitId.AtomicQueryV4,
        optional: false,
        query: {
          allowedIssuers: ['*'],
          type: 'KYCAgeCredential',
          context: NON_MERKLIZED_CONTEXT,
          credentialSubject: { documentType: { $eq: 99 } }
        }
      },
      userDID,
      { credential: restored, skipRevocation: true }
    );
    expect(res.circuitId).toBe('credentialAtomicQueryV4-16-16-64');
    expect(
      await proofService.verifyProof(
        { proof: res.proof, pub_signals: res.pub_signals },
        res.circuitId as CircuitId
      )
    ).toBe(true);
  });

  // Task 11 left `toCoreClaim`'s curve change covered only by type checking. This pins it
  // directly: a real schema, a real BLS12-381 issuer, and a signature that only verifies
  // if the claim was hashed in the issuer's field.
  it('pins toCoreClaim on bls12381: the issuer signature only verifies under its own curve', async () => {
    const cred = await idWallet.issueCredential(issuerDID, claimRequest(), merklizeOpts);
    const coreClaim = await idWallet.getCoreClaimFromCredential(cred);

    // non-merklized: the merklized root slot, which would carry a BN254 root, is unused
    expect(coreClaim.getMerklizedPosition()).toBe(MerklizedRootPosition.None);
    // and the schema's slot mapping really was applied: slotIndexA=birthday, slotIndexB=documentType
    const slots = coreClaim.rawSlotsAsInts();
    expect(slots[2]).toBe(19960424n);
    expect(slots[3]).toBe(99n);

    const sigProof = cred.getSignatureProof() as JJSignatureProof2026;
    expect(sigProof).toBeDefined();

    const issuerAuth = await credWallet.getAuthBJJCredential(issuerDID);
    const pubKey = JUBJUB_BLS12381.publicKeyFromHex(
      await kms.publicKey(getKMSIdByAuthCredential(issuerAuth, BLS12381))
    );

    const digestFor = (curve: Curve) => {
      const { hi, hv } = coreCurveFor(curve).hiHv(sigProof.coreClaim);
      return poseidonForCurve(curve).hash([hi, hv]);
    };

    expect(pubKey.verifyPoseidon(digestFor(BLS12381), sigProof.signature)).toBe(true);
    // the BN254 hash of the same claim is a different digest and must not verify
    expect(pubKey.verifyPoseidon(digestFor(BN254), sigProof.signature)).toBe(false);
  });
});
