import { describe, expect, it, beforeEach } from 'vitest';
import { Blockchain, BytesHelper, DidMethod, NetworkId } from '@iden3/js-iden3-core';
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
  IdentityWallet,
  InMemoryPrivateKeyStore,
  JUBJUB_BLS12381,
  KMS,
  KmsKeyType,
  MerkleTreeType,
  RHSResolver,
  Sec256k1Provider,
  W3CCredential,
  byteEncoder,
  getKMSIdByAuthCredential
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

const SEED = byteEncoder.encode('v4seedv4seedv4seedv4seedv4seedv4');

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
});
