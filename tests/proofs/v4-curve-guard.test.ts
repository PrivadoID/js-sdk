import { beforeEach, describe, expect, it } from 'vitest';
import { Blockchain, DidMethod, NetworkId } from '@iden3/js-iden3-core';
import {
  BjjProvider,
  BLS12381,
  CircuitId,
  CredentialStatusResolverRegistry,
  CredentialStatusType,
  CredentialWallet,
  IdentityCreationOptions,
  IdentityWallet,
  InMemoryPrivateKeyStore,
  KMS,
  KmsKeyType,
  ProofService,
  RHSResolver,
  Sec256k1Provider,
  byteEncoder,
  type ICircuitStorage,
  type ZeroKnowledgeProofRequest
} from '../../src';
import { MOCK_STATE_STORAGE, getInMemoryDataStorage } from '../helpers';

// both BLS12-381 jubjub coordinates of this seed are >= the BN254 modulus, so it also pins
// that the auth core claim is range-checked against the identity's own field
const SEED = byteEncoder.encode('overseed-0'.padEnd(32, 'x'));

const query = {
  context: 'ipfs://QmcUSKiHZ5UJbvn4JQz83e4HbFqUgMRJqNkWFNeL3DVn6D',
  type: 'KYCAgeCredential',
  credentialSubject: { birthday: { $lt: 20000101 } }
};

const reqFor = (circuitId: CircuitId, withQuery = true): ZeroKnowledgeProofRequest =>
  ({ id: 1, circuitId, ...(withQuery ? { query } : {}) } as ZeroKnowledgeProofRequest);

// the guard must fire before the prover asks for any circuit artifact
const touched: string[] = [];
const circuitStorage: ICircuitStorage = {
  loadCircuitData: async (id) => {
    touched.push(id);
    throw new Error(`circuit artifact loaded: ${id}`);
  },
  saveCircuitData: async () => {
    throw new Error('saveCircuitData must not be called');
  }
};

describe('curve guard in generateProof', () => {
  let idWallet: IdentityWallet;
  let proofService: ProofService;

  const opts: IdentityCreationOptions = {
    method: DidMethod.Iden3,
    blockchain: Blockchain.Polygon,
    networkId: NetworkId.Amoy,
    seed: SEED,
    revocationOpts: {
      type: CredentialStatusType.Iden3ReverseSparseMerkleTreeProof,
      id: 'http://rhs.example',
      genesisPublishingDisabled: true
    }
  };

  beforeEach(() => {
    touched.length = 0;
    const dataStorage = getInMemoryDataStorage(MOCK_STATE_STORAGE);
    const resolvers = new CredentialStatusResolverRegistry();
    resolvers.register(
      CredentialStatusType.Iden3ReverseSparseMerkleTreeProof,
      new RHSResolver(dataStorage.states)
    );
    const credWallet = new CredentialWallet(dataStorage, resolvers);
    const keyStore = new InMemoryPrivateKeyStore();
    const kms = new KMS();
    kms.registerKeyProvider(
      KmsKeyType.BabyJubJub,
      new BjjProvider(KmsKeyType.BabyJubJub, keyStore)
    );
    kms.registerKeyProvider(
      KmsKeyType.JubjubBls12381,
      new BjjProvider(KmsKeyType.JubjubBls12381, keyStore)
    );
    kms.registerKeyProvider(
      KmsKeyType.Secp256k1,
      new Sec256k1Provider(KmsKeyType.Secp256k1, keyStore)
    );
    idWallet = new IdentityWallet(kms, dataStorage, credWallet);
    proofService = new ProofService(idWallet, credWallet, circuitStorage, MOCK_STATE_STORAGE);
  });

  it('refuses a V4 circuit for a bn254 identity', async () => {
    const { did } = await idWallet.createIdentity(opts);
    await expect(proofService.generateProof(reqFor(CircuitId.AtomicQueryV4), did)).rejects.toThrow(
      /bls12381.*bn254|bn254.*bls12381/
    );
  });

  it('refuses a V3 circuit for a bls12381 identity', async () => {
    const { did } = await idWallet.createIdentity({ ...opts, curve: BLS12381 });
    await expect(
      proofService.generateProof(reqFor(CircuitId.AtomicQueryV3Stable), did)
    ).rejects.toThrow(/bn254.*bls12381|bls12381.*bn254/);
  });

  it('refuses a V4 auth circuit for a bn254 identity (the query-less branch)', async () => {
    const { did } = await idWallet.createIdentity(opts);
    await expect(proofService.generateProof(reqFor(CircuitId.AuthV4, false), did)).rejects.toThrow(
      /circuit authV4 is bls12381, identity .* is bn254/
    );
  });

  it('throws before loading any circuit artifact', async () => {
    const { did } = await idWallet.createIdentity(opts);
    await expect(proofService.generateProof(reqFor(CircuitId.AuthV4, false), did)).rejects.toThrow(
      /is bls12381, identity/
    );
    await expect(proofService.generateProof(reqFor(CircuitId.AtomicQueryV4), did)).rejects.toThrow(
      /is bls12381, identity/
    );
    expect(touched).toEqual([]);
  });

  it('resolves a profile DID to the genesis identity trees', async () => {
    const { did } = await idWallet.createIdentity(opts);
    const profile = await idWallet.createProfile(did, 7, 'http://verifier.example');
    // a profile has no trees of its own: this must reach the genesis tree and report the mismatch
    await expect(
      proofService.generateProof(reqFor(CircuitId.AtomicQueryV4), profile)
    ).rejects.toThrow(/is bls12381, identity .* is bn254/);
  });

  it('is invisible when the curves agree, including for a profile', async () => {
    const { did } = await idWallet.createIdentity(opts);
    const profile = await idWallet.createProfile(did, 7, 'http://verifier.example');
    for (const identifier of [did, profile]) {
      const err = await proofService
        .generateProof(reqFor(CircuitId.AtomicQueryV3Stable), identifier)
        .then(
          () => undefined,
          (e: Error) => e
        );
      expect(err?.message).not.toMatch(/is bn254, identity|is bls12381, identity|Merkle tree/i);
    }
  });

  it('lets a bls12381 identity through to proving for authV4 and authV4-8-32', async () => {
    const { did } = await idWallet.createIdentity({ ...opts, curve: BLS12381 });
    for (const circuitId of [CircuitId.AuthV4, CircuitId.AuthV4_8_32]) {
      touched.length = 0;
      const req = { ...reqFor(circuitId, false), params: { challenge: '12345' } };
      // the stub circuit storage is the first thing the prover touches, after inputs are built
      await expect(proofService.generateProof(req, did)).rejects.toThrow(
        `circuit artifact loaded: ${circuitId}`
      );
      expect(touched).toEqual([circuitId]);
    }
  });
});
