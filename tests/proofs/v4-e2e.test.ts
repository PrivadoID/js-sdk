/**
 * End-to-end V4 (BLS12-381) proof generation against the real proving keys.
 *
 * READ THIS BEFORE TRUSTING A GREEN RUN.
 *
 * The credential-circuit tests here (credentialAtomicQueryV4, linkedMultiQueryV2)
 * prove something narrower than they appear to. They work only while the credential
 * stays in memory: `InMemoryDataSource.save` stores the live object by reference and
 * the credential wallet never serializes it, so `BJJSignatureProof2021.fromJSON` is
 * never reached and the credential keeps its curve-correct `JubjubSignature`.
 *
 * The moment a V4 credential crosses a JSON boundary — IndexedDB or localStorage,
 * an iden3comm message, a wallet reload — `fromJSON` (src/verifiable/proof.ts) parses
 * the issuer's claim signature with the BabyJubJub class unconditionally and the path
 * breaks — loudly, or worse, silently. The last two tests in this file pin both branches
 * deliberately; they assert a FAILURE and must keep asserting it until the credential
 * format carries its curve. If either ever starts passing, the limitation is gone and the
 * test should be inverted, not deleted.
 *
 * So: the V4 credential path is NOT production ready. Only `authV4` and `authV4-8-32`
 * are unblocked end to end.
 *
 * Merklized credentials on V4 are out of scope: `toCoreClaim` takes its merklized root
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
import { Options } from '@iden3/js-jsonld-merklization';
// the BLS12-381 signature class itself, to rebuild the round-tripped signature on the curve
// the issuer actually signed on and show that it no longer verifies there
import { Point as BlsPoint, Signature as BlsSignature } from '@iden3/js-crypto/bls12381';
import {
  BJJSignatureProof2021,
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
  JUBJUB_BN254,
  KMS,
  ProofService,
  W3CCredential,
  ZeroKnowledgeProofRequest,
  coreCurveFor,
  type Curve,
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

  // Pins the R20 limitation: a V4 credential cannot survive a JSON round trip.
  //
  // `BJJSignatureProof2021.fromJSON` (src/verifiable/proof.ts) parses the issuer's claim
  // signature with `Signature.newFromCompressed`, the BabyJubJub class, regardless of the
  // curve the issuer signed on. A BLS12-381 signature compresses to 64 bytes in exactly the
  // same layout — 32 bytes of packed R8 then S — so the parse does not fail on length. It
  // fails, or does not, on whether those first 32 bytes happen to decompress to a point of
  // the *BabyJubJub* curve. There are therefore two outcomes, and BOTH are pinned below:
  // the throwing one and the silent one, which is the dangerous one.
  //
  // THE PINNED REVOCATION NONCES ARE LOAD-BEARING. `issueCredential` picks a random
  // revocation nonce when none is given; the nonce goes into the core claim, so the claim
  // digest and the issuer's (deterministic) signature over it change with every run. Over
  // nonces 0..39 with the V4_SEED_* identities, 11 of 40 land on the silent branch, so an
  // unpinned nonce makes whichever of these two tests asserts the other branch fail about a
  // quarter of the time. Nonce 0 selects the throwing branch, nonce 5 the silent one; both
  // are stable because every input to the signature is derived from the fixed seeds.
  //
  // Both tests assert a FAILURE and must keep asserting it until the credential format
  // carries its curve. If either starts failing because the behavior improved, the
  // limitation is gone and the test should be inverted, not deleted.
  const ROUND_TRIP_NONCE_UNPACK_THROWS = 0;
  const ROUND_TRIP_NONCE_SILENT_CORRUPTION = 5;

  it('a V4 credential cannot survive a JSON round trip: the parse throws', async () => {
    const cred = await idWallet.issueCredential(
      issuerDID,
      claimRequest(ROUND_TRIP_NONCE_UNPACK_THROWS),
      merklizeOpts
    );
    const inMemory = cred.getBJJSignature2021Proof();
    expect(inMemory).toBeDefined();

    // in memory the signature is the BLS12-381 object the issuer actually produced
    expect(() => JUBJUB_BLS12381.r8s((inMemory as BJJSignatureProof2021).signature)).not.toThrow();

    // serializing is fine; it is reading the credential back that breaks. Anything that
    // throws on this line fails the test on its own message rather than being mistaken
    // for the limitation below.
    const json = JSON.parse(JSON.stringify(cred));

    // these signature bytes are not a BabyJubJub point, so the credential never even comes
    // back, let alone with a readable signature
    expect(() => W3CCredential.fromJSON(json)).toThrow(/unpackSignature/);
  });

  it('a V4 credential cannot survive a JSON round trip: the parse silently corrupts', async () => {
    const cred = await idWallet.issueCredential(
      issuerDID,
      claimRequest(ROUND_TRIP_NONCE_SILENT_CORRUPTION),
      merklizeOpts
    );
    const issued = cred.getBJJSignature2021Proof() as BJJSignatureProof2021;
    expect(issued).toBeDefined();
    const [issuedR8x, issuedR8y, issuedS] = JUBJUB_BLS12381.r8s(issued.signature);

    const json = JSON.parse(JSON.stringify(cred));

    // the dangerous branch: these bytes DO decompress on BabyJubJub, so nothing throws and
    // the caller gets a credential back that looks intact
    const restored = W3CCredential.fromJSON(json);
    const roundTripped = restored.getBJJSignature2021Proof() as BJJSignatureProof2021;
    expect(roundTripped).toBeDefined();

    // but the signature it carries is not the issuer's. Compression packs y and the sign of
    // x, so reading the same 32 bytes on the wrong curve keeps y and S and recovers a
    // DIFFERENT x — a different point, on a curve the issuer never signed on.
    const [restoredR8x, restoredR8y, restoredS] = JUBJUB_BN254.r8s(roundTripped.signature);
    expect(restoredR8y).toBe(issuedR8y);
    expect(restoredS).toBe(issuedS);
    expect(restoredR8x).not.toBe(issuedR8x);

    // and it does not verify: the issuer's BLS12-381 key accepts the signature it produced
    // and rejects the round-tripped one, over the very same claim digest
    const issuerAuth = await credWallet.getAuthBJJCredential(issuerDID);
    const pubKey = JUBJUB_BLS12381.publicKeyFromHex(
      await kms.publicKey(getKMSIdByAuthCredential(issuerAuth, BLS12381))
    );
    const { hi, hv } = coreCurveFor(BLS12381).hiHv(issued.coreClaim);
    const digest = poseidonForCurve(BLS12381).hash([hi, hv]);
    expect(pubKey.verifyPoseidon(digest, issued.signature)).toBe(true);
    expect(
      pubKey.verifyPoseidon(
        digest,
        new BlsSignature(new BlsPoint(restoredR8x, restoredR8y), restoredS)
      )
    ).toBe(false);

    // the corruption surfaces far from here in real use: `AtomicQueryV3Inputs.inputsMarshal`
    // reads the signature through the BLS12-381 adapter, which finds a BabyJubJub object and
    // fails on a missing `r8`. Asserted directly so nobody has to rediscover where it lands.
    expect(() => JUBJUB_BLS12381.r8s(roundTripped.signature)).toThrow(
      /Cannot read properties of undefined/
    );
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

    const sigProof = cred.getBJJSignature2021Proof() as BJJSignatureProof2021;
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
