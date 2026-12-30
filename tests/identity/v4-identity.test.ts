import { describe, expect, it, beforeEach } from 'vitest';
import { Blockchain, BytesHelper, DID, DidMethod, NetworkId } from '@iden3/js-iden3-core';
import { Proof, ZERO_HASH } from '@iden3/js-merkletree';
import {
  BjjProvider,
  BLS12381,
  BN254,
  CredentialStatusResolverRegistry,
  CredentialStatusType,
  CredentialWallet,
  ICredentialWallet,
  IDataStorage,
  IdentityCreationOptions,
  IdentityMerkleTreeMetaInformation,
  IdentityWallet,
  AuthV2Inputs,
  InMemoryMerkleTreeStorage,
  InMemoryPrivateKeyStore,
  JUBJUB_BLS12381,
  JUBJUB_BN254,
  JubjubSignature,
  KMS,
  KmsKeyType,
  MerkleTreeType,
  RHSResolver,
  Sec256k1Provider,
  TreeState,
  W3CCredential,
  byteDecoder,
  byteEncoder,
  coreCurveFor,
  generateProfileDID,
  getKMSIdByAuthCredential,
  type Curve
} from '../../src';
import { MOCK_STATE_STORAGE, getInMemoryDataStorage } from '../helpers';

/**
 * DIDs pinned from the BN254 code path *before* curve support was threaded through
 * identity creation (commit 3e4d701, `createIdentity` with no `curve` option).
 * These must never change.
 */
const BN254_PINS = [
  {
    name: 'SEED_ISSUER',
    seed: byteEncoder.encode('seedseedseedseedseedseedseedseed'),
    did: 'did:iden3:polygon:amoy:xCRp75DgAdS63W65fmXHz6p9DwdonuRU9e46DifhX',
    x: '12689946205115283987955975595404994554450730493318373962007247546126698284221',
    y: '7167756157897364449031342194329239852972118679001660578035283315635687385895'
  },
  {
    name: 'SEED_USER',
    seed: byteEncoder.encode('seedseedseedseedseedseedseeduser'),
    did: 'did:iden3:polygon:amoy:x7Z95VkUuyo6mqraJw2VGwCfqTzdqhM1RVjRHzcpK',
    x: '7048122466881104134604163172785069797087518045716632529526062614873933150417',
    y: '20898933938303233175708960362158720025872369120296335133387016984480469082192'
  },
  {
    name: 'SEED_PIN',
    seed: byteEncoder.encode('pin'.repeat(10) + 'pi'),
    did: 'did:iden3:polygon:amoy:xD6DLTJVMF4MwgNEYWQ9QiMVAyfmTJp144qJRPyco',
    x: '20772764681491773545147442068424800100954375399906230269970011233908581182811',
    y: '20806932898225485072023585154122117391067617955210455778634100587247476031501'
  }
];

/**
 * Profile DIDs pinned from the BN254 code path *before* `generateProfileDID` took a curve
 * (commit 8360ed1, when it called `Id.profileId` with no hash argument). Every profile a
 * wallet has already stored must keep resolving to exactly the same DID.
 */
const BN254_PROFILE_PINS = [
  {
    seed: BN254_PINS[0].seed,
    name: BN254_PINS[0].name,
    nonce: 10,
    profileDID: 'did:iden3:polygon:amoy:xHMd1mimHu3Gc1nhe3DXrimqUCNtgYP8gcuGAHgxm'
  },
  {
    seed: BN254_PINS[0].seed,
    name: BN254_PINS[0].name,
    nonce: 777,
    profileDID: 'did:iden3:polygon:amoy:xE3h4JtN2kjEXHghKGKR2GtXSULeeQcLfmn4wEgcV'
  },
  {
    seed: BN254_PINS[1].seed,
    name: BN254_PINS[1].name,
    nonce: 10,
    profileDID: 'did:iden3:polygon:amoy:xHciWMmY53TiFJRXH9xRK2VQzGX15gj2rvqa2GNoh'
  },
  {
    seed: BN254_PINS[1].seed,
    name: BN254_PINS[1].name,
    nonce: 777,
    profileDID: 'did:iden3:polygon:amoy:xDLAgEFPZFhRbTyp8Xe3ob7Lm52Qk5XULGQgu7yBS'
  }
];

/**
 * KMS key paths pinned from `getKMSIdByAuthCredential` *before* it learned about
 * curves (commit 1e7aea0, called with one argument). Existing wallets resolve real
 * keys through this function, so these must never change.
 */
const BN254_KMS_PINS = [
  {
    name: 'SEED_ISSUER',
    x: BN254_PINS[0].x,
    y: BN254_PINS[0].y,
    type: 'BJJ',
    id: 'BJJ:27eb6114eeff7eb030b34d1db28b46d61cb6d7efbec190a0b1c1664664ced88f'
  },
  {
    name: 'SEED_USER',
    x: BN254_PINS[1].x,
    y: BN254_PINS[1].y,
    type: 'BJJ',
    id: 'BJJ:50e05929484283e4a0d7a448222c10e19fe4d9638e57507fea2551119f60342e'
  }
];

/**
 * Challenge / message signature parts pinned from the BabyJubJub code path *before*
 * `sign` and `signChallenge` became curve neutral (commit 97a77af, when they still
 * returned `Signature.newFromCompressed(...)`), for the identity created from SEED.
 * These are exactly the `challengeSignatureR8x` / `R8y` / `S` a circuit is handed.
 */
const BN254_SIGNATURE_PINS: {
  name: string;
  challenge?: bigint;
  message?: string;
  r8x: string;
  r8y: string;
  s: string;
}[] = [
  {
    name: 'signChallenge(10)',
    challenge: 10n,
    r8x: '5507635164161887854897640869943700989322734571309100263281613609776417078999',
    r8y: '331713779407802302848887760059224451294900570862728443379070154511537876646',
    s: '2491682961720449288127962574486872043698090291853468744530427746450668129671'
  },
  {
    name: 'signChallenge(12345678901234567890)',
    challenge: 12345678901234567890n,
    r8x: '13277011198655982986096844165806677840614329640603695531579434881313078559550',
    r8y: '19055379482003945433182141061879270829542835184166446035132142202338608937079',
    s: '65023814391232166625518209198455183813820065746092488436280150681872689163'
  },
  {
    name: "sign('v4-sign-pin')",
    message: 'v4-sign-pin',
    r8x: '3811751530570903962948402554824626575809388179520118323872193468328627154467',
    r8y: '12595603543635092699807217712959507853646227370294112382228656737489666882886',
    s: '2250271139922672519930151631726323253517438553247717075502254913987793861294'
  }
];

const SEED = byteEncoder.encode('v4seedv4seedv4seedv4seedv4seedv4');

/** A marshallable AuthV2Inputs around one challenge signature. */
const authInputsFor = async (
  idWallet: IdentityWallet,
  did: DID,
  credential: W3CCredential,
  signature: JubjubSignature,
  challenge: bigint,
  curve: Curve
): Promise<AuthV2Inputs> => {
  const incProof = await idWallet.generateCredentialMtp(did, credential);
  const nonRevProof = await idWallet.generateNonRevocationMtp(did, credential);

  const inputs = new AuthV2Inputs();
  inputs.genesisID = DID.idFromDID(did);
  inputs.profileNonce = 0n;
  inputs.authClaim = await idWallet.getCoreClaimFromCredential(credential);
  inputs.authClaimIncMtp = incProof.proof;
  inputs.authClaimNonRevMtp = nonRevProof.proof;
  inputs.treeState = incProof.treeState as TreeState;
  inputs.gistProof = { root: ZERO_HASH, proof: new Proof() };
  inputs.signature = signature;
  inputs.curve = curve;
  inputs.challenge = challenge;
  return inputs;
};

const registerJubjubProviders = (): KMS => {
  const keyStore = new InMemoryPrivateKeyStore();
  const kms = new KMS();
  kms.registerKeyProvider(KmsKeyType.BabyJubJub, new BjjProvider(KmsKeyType.BabyJubJub, keyStore));
  kms.registerKeyProvider(
    KmsKeyType.JubjubBls12381,
    new BjjProvider(KmsKeyType.JubjubBls12381, keyStore)
  );
  kms.registerKeyProvider(
    KmsKeyType.Secp256k1,
    new Sec256k1Provider(KmsKeyType.Secp256k1, keyStore)
  );
  return kms;
};

describe('v4 identity', () => {
  let credWallet: ICredentialWallet;
  let idWallet: IdentityWallet;
  let dataStorage: IDataStorage;
  let kms: KMS;

  const opts: IdentityCreationOptions = {
    method: DidMethod.Iden3,
    blockchain: Blockchain.Polygon,
    networkId: NetworkId.Amoy,
    revocationOpts: {
      type: CredentialStatusType.Iden3ReverseSparseMerkleTreeProof,
      id: 'http://rhs.example',
      genesisPublishingDisabled: true
    }
  };

  beforeEach(() => {
    dataStorage = getInMemoryDataStorage(MOCK_STATE_STORAGE);
    const resolvers = new CredentialStatusResolverRegistry();
    resolvers.register(
      CredentialStatusType.Iden3ReverseSparseMerkleTreeProof,
      new RHSResolver(dataStorage.states)
    );
    credWallet = new CredentialWallet(dataStorage, resolvers);
    kms = registerJubjubProviders();
    idWallet = new IdentityWallet(kms, dataStorage, credWallet);
  });

  it('creates an identity whose trees and state are bls12381', async () => {
    const { did } = await idWallet.createIdentity({ ...opts, seed: SEED, curve: BLS12381 });
    for (const type of [MerkleTreeType.Claims, MerkleTreeType.Revocations, MerkleTreeType.Roots]) {
      const tree = await dataStorage.mt.getMerkleTreeByIdentifierAndType(did.string(), type);
      expect(tree.curve.name).toBe('bls12381');
    }
  });

  it('creates a bls12381 identity whose jubjub coordinates exceed the bn254 modulus', async () => {
    // 'overseed-0': x and y are both >= the BN254 modulus. createAuthCoreClaim used to range
    // check the slots against Constants.Q and threw "Slot IndexA not in field".
    const seed = byteEncoder.encode('overseed-0'.padEnd(32, 'x'));
    const { did, credential } = await idWallet.createIdentity({ ...opts, seed, curve: BLS12381 });
    const [x, y] = JUBJUB_BLS12381.xy(
      JUBJUB_BLS12381.publicKeyFromHex(
        await kms.publicKey(await getKMSIdByAuthCredential(credential, BLS12381))
      )
    );
    expect(x).toBeGreaterThanOrEqual(BN254.modulus);
    expect(y).toBeGreaterThanOrEqual(BN254.modulus);
    expect(did.string()).toMatch(/^did:iden3:/);
  });

  it('gives a different DID than the same seed on bn254', async () => {
    const a = await idWallet.createIdentity({ ...opts, seed: SEED, curve: BN254 });

    dataStorage = getInMemoryDataStorage(MOCK_STATE_STORAGE);
    const resolvers = new CredentialStatusResolverRegistry();
    resolvers.register(
      CredentialStatusType.Iden3ReverseSparseMerkleTreeProof,
      new RHSResolver(dataStorage.states)
    );
    credWallet = new CredentialWallet(dataStorage, resolvers);
    kms = registerJubjubProviders();
    idWallet = new IdentityWallet(kms, dataStorage, credWallet);

    const b = await idWallet.createIdentity({ ...opts, seed: SEED, curve: BLS12381 });
    expect(a.did.string()).not.toBe(b.did.string());
  });

  it('issues an auth credential carrying the bls12381 public key', async () => {
    const { did, credential } = await idWallet.createIdentity({
      ...opts,
      seed: SEED,
      curve: BLS12381
    });
    expect(credential.credentialSubject.x).toBeDefined();
    expect(credential.credentialSubject.y).toBeDefined();
    // the point must be on the BLS12-381 Jubjub curve, i.e. in its scalar field
    expect(BigInt(credential.credentialSubject.x as string)).toBeLessThan(BLS12381.modulus);
    expect(BigInt(credential.credentialSubject.y as string)).toBeLessThan(BLS12381.modulus);
    // and the issuer state recorded in the credential is the bls12381 genesis state
    const claimsTree = await dataStorage.mt.getMerkleTreeByIdentifierAndType(
      did.string(),
      MerkleTreeType.Claims
    );
    expect(claimsTree.curve.name).toBe('bls12381');
  });

  it('throws when the merkle tree storage ignores the requested curve', async () => {
    // `IMerkleTreeStorage.createIdentityMerkleTrees` takes the curve as an *optional* argument, so
    // a third-party storage written before this branch compiles unchanged and drops it. Without
    // the check the identity would be created with BN254 trees and a BLS12-381 genesis state.
    class CurveIgnoringMerkleTreeStorage extends InMemoryMerkleTreeStorage {
      createIdentityMerkleTrees(identifier: string): Promise<IdentityMerkleTreeMetaInformation[]> {
        return super.createIdentityMerkleTrees(identifier);
      }
    }

    const storage: IDataStorage = {
      ...getInMemoryDataStorage(MOCK_STATE_STORAGE),
      mt: new CurveIgnoringMerkleTreeStorage(40)
    };
    const wallet = new IdentityWallet(registerJubjubProviders(), storage, credWallet);

    await expect(wallet.createIdentity({ ...opts, seed: SEED, curve: BLS12381 })).rejects.toThrow(
      /merkle tree storage ignored the requested curve: identity asked for bls12381 but the claims tree hashes in bn254/
    );
  });

  it('records no curve on the trees of a bn254 identity', async () => {
    const { did } = await idWallet.createIdentity({ ...opts, seed: SEED });
    const tree = await dataStorage.mt.getMerkleTreeByIdentifierAndType(
      did.string(),
      MerkleTreeType.Claims
    );
    expect(tree.curve.name).toBe('bn254');
  });

  for (const pin of BN254_PINS) {
    it(`still creates the pinned bn254 identity for ${pin.name} with no curve given`, async () => {
      const { did, credential } = await idWallet.createIdentity({ ...opts, seed: pin.seed });
      expect(did.string()).toBe(pin.did);
      expect(credential.credentialSubject.x).toBe(pin.x);
      expect(credential.credentialSubject.y).toBe(pin.y);
    });
  }

  describe('profiles', () => {
    const verifier = 'http://verifier.example';

    for (const pin of BN254_PROFILE_PINS) {
      it(`still derives the pinned bn254 profile DID for ${pin.name} at nonce ${pin.nonce}`, async () => {
        const { did } = await idWallet.createIdentity({ ...opts, seed: pin.seed });
        expect((await idWallet.createProfile(did, pin.nonce, verifier)).string()).toBe(
          pin.profileDID
        );
        // and so does the helper on its own, both with the curve left out and with BN254 given
        expect(generateProfileDID(did, pin.nonce).string()).toBe(pin.profileDID);
        expect(generateProfileDID(did, pin.nonce, BN254).string()).toBe(pin.profileDID);
      });
    }

    it('derives a bn254 profile for a DID the wallet does not hold', async () => {
      // `createProfile` takes any DID, including one this wallet never created and so has no
      // merkle trees for (`tests/iden3comm/jwe-x25519.test.ts` does exactly this). There is no
      // curve to read in that case, and the answer has to stay what it was before curves.
      const pin = BN254_PROFILE_PINS[0];
      const did = DID.parse(BN254_PINS[0].did);
      await expect(
        dataStorage.mt.getMerkleTreeByIdentifierAndType(did.string(), MerkleTreeType.Claims)
      ).rejects.toThrow();

      expect((await idWallet.createProfile(did, pin.nonce, verifier)).string()).toBe(
        pin.profileDID
      );
    });

    it('hashes a bls12381 identity profile with bls12381 poseidon', async () => {
      const { did } = await idWallet.createIdentity({ ...opts, seed: SEED, curve: BLS12381 });
      const profileDID = await idWallet.createProfile(did, 777, verifier);

      const id = DID.idFromDID(did);
      expect(DID.idFromDID(profileDID).bigInt()).toBe(
        coreCurveFor(BLS12381).profileId(id, 777n).bigInt()
      );
      // the BN254 profile id of the same identity and nonce is a different id entirely, and is
      // what the wallet used to return
      expect(DID.idFromDID(profileDID).bigInt()).not.toBe(
        coreCurveFor(BN254).profileId(id, 777n).bigInt()
      );
      // the profile is stored under the curve-correct DID, so it resolves back to its genesis
      const { nonce, genesisDID } = await idWallet.getGenesisDIDMetadata(profileDID);
      expect(nonce).toBe(777);
      expect(genesisDID.string()).toBe(did.string());
    });
  });

  describe('getKMSIdByAuthCredential', () => {
    const authCredential = (x: string, y: string): W3CCredential => {
      const credential = new W3CCredential();
      credential.type = ['VerifiableCredential', 'AuthBJJCredential'];
      credential.credentialSubject = { x, y };
      return credential;
    };

    for (const pin of BN254_KMS_PINS) {
      it(`resolves the pinned bn254 key path for ${pin.name} with no curve given`, () => {
        const id = getKMSIdByAuthCredential(authCredential(pin.x, pin.y));
        expect(id.type).toBe(pin.type);
        expect(id.id).toBe(pin.id);
        // passing BN254 explicitly must be the same thing
        expect(getKMSIdByAuthCredential(authCredential(pin.x, pin.y), BN254)).toEqual(id);
      });
    }

    it('resolves a bls12381 key the KMS can actually sign with', async () => {
      const { credential } = await idWallet.createIdentity({
        ...opts,
        seed: SEED,
        curve: BLS12381
      });

      const keyId = getKMSIdByAuthCredential(credential, BLS12381);
      expect(keyId.type).toBe(KmsKeyType.JubjubBls12381);
      expect(keyId.id.startsWith(`${KmsKeyType.JubjubBls12381}:`)).toBe(true);

      // the BN254 resolution of the same credential must not be mistaken for it
      expect(getKMSIdByAuthCredential(credential).id).not.toBe(keyId.id);

      // the key path must name the key the identity actually created: the KMS finds it,
      // and what it signs verifies under the public key the credential carries
      const challenge = 12345678901234567890n;
      const sigBytes = await kms.sign(keyId, BytesHelper.intToBytes(challenge));
      const pubKey = JUBJUB_BLS12381.publicKeyFromXY(
        BigInt(credential.credentialSubject.x as string),
        BigInt(credential.credentialSubject.y as string)
      );
      expect(
        pubKey.verifyPoseidon(challenge, JUBJUB_BLS12381.signatureFromCompressed(sigBytes))
      ).toBe(true);

      // without the curve the key path names a BabyJubJub key that was never created
      await expect(
        kms.sign(getKMSIdByAuthCredential(credential), BytesHelper.intToBytes(challenge))
      ).rejects.toThrow();
    });
  });

  describe('challenge signatures', () => {
    for (const pin of BN254_SIGNATURE_PINS) {
      it(`still produces the pinned bn254 ${pin.name} with no curve given`, async () => {
        const { did, credential } = await idWallet.createIdentity({ ...opts, seed: SEED });
        const signature = pin.message
          ? await idWallet.sign(byteEncoder.encode(pin.message), credential)
          : await idWallet.signChallenge(pin.challenge as bigint, credential);

        const [r8x, r8y, s] = JUBJUB_BN254.r8s(signature);
        expect(r8x.toString()).toBe(pin.r8x);
        expect(r8y.toString()).toBe(pin.r8y);
        expect(s.toString()).toBe(pin.s);

        // and the values a circuit sees are those same three strings
        const inputs = await authInputsFor(
          idWallet,
          did,
          credential,
          signature,
          pin.challenge ?? 1n,
          BN254
        );
        const marshalled = JSON.parse(byteDecoder.decode(inputs.inputsMarshal()));
        expect(marshalled.challengeSignatureR8x).toBe(pin.r8x);
        expect(marshalled.challengeSignatureR8y).toBe(pin.r8y);
        expect(marshalled.challengeSignatureS).toBe(pin.s);
      });
    }

    it('round-trips a bls12381 challenge signature into AuthV2Inputs', async () => {
      const { did, credential } = await idWallet.createIdentity({
        ...opts,
        seed: SEED,
        curve: BLS12381
      });

      const challenge = 12345678901234567890n;
      const signature = await idWallet.signChallenge(challenge, credential, BLS12381);

      // the wallet parsed it with the BLS12-381 class, not the BabyJubJub one
      const [r8x, r8y, s] = JUBJUB_BLS12381.r8s(signature);
      expect(r8x).toBeLessThan(BLS12381.modulus);
      expect(r8y).toBeLessThan(BLS12381.modulus);

      // it verifies under the credential's public key, so the parse was faithful
      const pubKey = JUBJUB_BLS12381.publicKeyFromXY(
        BigInt(credential.credentialSubject.x as string),
        BigInt(credential.credentialSubject.y as string)
      );
      expect(pubKey.verifyPoseidon(challenge, signature)).toBe(true);

      // and it survives marshalling into the auth circuit inputs as the BLS values
      const inputs = await authInputsFor(idWallet, did, credential, signature, challenge, BLS12381);
      const marshalled = JSON.parse(byteDecoder.decode(inputs.inputsMarshal()));
      expect(marshalled.challengeSignatureR8x).toBe(r8x.toString());
      expect(marshalled.challengeSignatureR8y).toBe(r8y.toString());
      expect(marshalled.challengeSignatureS).toBe(s.toString());

      // reading the same signature as BabyJubJub cannot work at all: the two classes
      // name the parts differently, which is the whole reason the adapter exists
      expect(() => JUBJUB_BN254.r8s(signature)).toThrow();
    });
  });
});
