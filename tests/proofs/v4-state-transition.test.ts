/**
 * stateTransitionV4 against the real proving keys: an identity created on BLS12-381 generates
 * a state transition proof, and the proof verifies against the real verification key.
 *
 * Publishing goes to StateBls.transitState. No deployment is reachable from here, so what is
 * pinned is the calldata `publishState` produces for a real proof, decoded against the BLS
 * overload and compared with the EIP-2537 words the contracts repo's reference encoder yields.
 *
 * The artifacts are gitignored, so the suite skips when they are absent.
 */
import { existsSync } from 'fs';
import path from 'path';
import { ethers, JsonRpcProvider } from 'ethers';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { Blockchain, DID, DidMethod, NetworkId } from '@iden3/js-iden3-core';
import { Hash } from '@iden3/js-merkletree';
import type { ZKProof } from '@iden3/js-jwz';
import {
  BLS12381,
  BN254,
  CircuitId,
  CredentialRequest,
  CredentialStatusResolverRegistry,
  CredentialStatusType,
  CredentialWallet,
  EthStateStorage,
  FSCircuitStorage,
  IDataStorage,
  IdentityCreationOptions,
  IdentityWallet,
  IStateStorage,
  IZKProver,
  NativeProver,
  StateTransitionPubSignals,
  StateTransitionV4PubSignals,
  TransactionService,
  TreeState,
  byteEncoder,
  defaultEthConnectionConfig,
  type Curve
} from '../../src';
import {
  getInMemoryDataStorage,
  LocalTreeRevocationResolver,
  registerKeyProvidersInMemoryKMS,
  V4_NON_MERKLIZED_SCHEMA,
  V4_SEED_ISSUER,
  V4_SEED_USER,
  V4_STATE_STORAGE
} from '../helpers';
import { schemaLoaderForTests } from '../mocks/schema';

const TESTDATA = path.join(__dirname, './testdata');
// the chain is never reached: the provider's fee data, the gas estimate and the send are stubbed
const ETH_STATE_CONFIG = {
  ...defaultEthConnectionConfig,
  chainId: 80002,
  contractAddress: '0x0000000000000000000000000000000000000001'
};

const haveArtifacts = ['stateTransition', 'stateTransitionV4'].every((dir) =>
  existsSync(path.join(TESTDATA, dir, 'circuit_final.zkey'))
);

describe.runIf(haveArtifacts).sequential('stateTransitionV4 end to end', () => {
  const circuitStorage = new FSCircuitStorage({ dirname: TESTDATA });
  const nativeProver = new NativeProver(circuitStorage);
  const ethSigner = ethers.Wallet.createRandom();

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

  // Everything a transition needs, on a fresh identity of the given curve: the identity moves
  // from its genesis state to a new one by adding a credential to its claims tree.
  const setup = async (curve: Curve, states: IStateStorage) => {
    const dataStorage: IDataStorage = getInMemoryDataStorage(states);
    const resolvers = new CredentialStatusResolverRegistry();
    resolvers.register(
      CredentialStatusType.Iden3ReverseSparseMerkleTreeProof,
      new LocalTreeRevocationResolver(() => idWallet)
    );
    const credWallet = new CredentialWallet(dataStorage, resolvers);
    const idWallet = new IdentityWallet(registerKeyProvidersInMemoryKMS(), dataStorage, credWallet);

    const { did } = await idWallet.createIdentity({ ...identityOpts, seed: V4_SEED_ISSUER, curve });
    const { did: subject } = await idWallet.createIdentity({
      ...identityOpts,
      seed: V4_SEED_USER,
      curve
    });
    const request: CredentialRequest = {
      credentialSchema: V4_NON_MERKLIZED_SCHEMA,
      type: 'KYCAgeCredential',
      credentialSubject: { id: subject.string(), birthday: 19960424, documentType: 99 },
      expiration: 2793526400,
      revocationOpts: {
        type: CredentialStatusType.Iden3ReverseSparseMerkleTreeProof,
        id: 'http://rhs.example'
      }
    };
    const merklizeOpts = { documentLoader: schemaLoaderForTests() };
    const cred = await idWallet.issueCredential(did, request, merklizeOpts);
    const { oldTreeState } = await idWallet.addCredentialsToMerkleTree([cred], did);
    return { idWallet, dataStorage, did, oldTreeState };
  };

  /** the proving path of `transitState`, with the proof and its circuit kept for the asserts */
  const capturingProver = () => {
    const calls: { circuitId: string; proof: ZKProof }[] = [];
    const prover: IZKProver = {
      generate: async (inputs, circuitId) => {
        const proof = await nativeProver.generate(inputs, circuitId as CircuitId);
        calls.push({ circuitId, proof });
        return proof;
      },
      verify: (zkp, circuitId) => nativeProver.verify(zkp, circuitId as CircuitId)
    };
    return { prover, calls };
  };

  const publishedProofs = () => {
    const published: ZKProof[] = [];
    const states: IStateStorage = {
      ...V4_STATE_STORAGE,
      publishState: async (proof) => {
        published.push(proof as ZKProof);
        return '0x';
      }
    };
    return { states, published };
  };

  describe('on a BLS12-381 identity', () => {
    let proof: ZKProof;
    let oldTreeState: TreeState;
    let did: DID;
    let calls: ReturnType<typeof capturingProver>['calls'];

    beforeAll(async () => {
      const { states } = publishedProofs();
      const ctx = await setup(BLS12381, states);
      const captured = capturingProver();
      await ctx.idWallet.transitState(ctx.did, ctx.oldTreeState, true, ethSigner, captured.prover);
      calls = captured.calls;
      proof = calls[0].proof;
      oldTreeState = ctx.oldTreeState;
      did = ctx.did;
    });

    it('proves with stateTransitionV4 and says which curve the proof is on', () => {
      expect(calls).toHaveLength(1);
      expect(calls[0].circuitId).toBe(CircuitId.StateTransitionV4);
      expect(proof.proof).toMatchObject({ curve: 'bls12381' });
    });

    it('verifies against the real verification key', async () => {
      expect(await nativeProver.verify(proof, CircuitId.StateTransitionV4)).toBe(true);

      // the check is not vacuous: an altered public signal fails it
      const tampered = [...proof.pub_signals];
      tampered[2] = (BigInt(tampered[2]) + 1n).toString();
      expect(
        await nativeProver.verify(
          { proof: proof.proof, pub_signals: tampered },
          CircuitId.StateTransitionV4
        )
      ).toBe(false);
    });

    it('proves the transition the wallet made, and its public signals parse on bls12381', () => {
      const signals = new StateTransitionV4PubSignals().pubSignalsUnmarshal(
        byteEncoder.encode(JSON.stringify(proof.pub_signals))
      );
      expect(signals.userId.bigInt()).toBe(DID.idFromDID(did).bigInt());
      expect(signals.oldUserState.bigInt()).toBe(oldTreeState.state.bigInt());
      expect(signals.isOldStateGenesis).toBe(true);
      expect(signals.newUserState.bigInt()).not.toBe(signals.oldUserState.bigInt());
      expect(Hash.fromBigInt(signals.newUserState.bigInt(), BLS12381)).toBeDefined();
    });

    describe('publishState', () => {
      // the two overloads a StateBls deployment exposes
      const BLS_FRAGMENT =
        'function transitState(uint256 id, uint256 oldState, uint256 newState, bool isOldStateGenesis, uint256[4] a, uint256[8] b, uint256[4] c)';
      const BN254_FRAGMENT =
        'function transitState(uint256 id, uint256 oldState, uint256 newState, bool isOldStateGenesis, uint256[2] a, uint256[2][2] b, uint256[2] c)';
      const blsInterface = new ethers.Interface([BLS_FRAGMENT]);

      // prepareInputsBls from iden3/contracts test/utils/state-utils.ts, written out
      const referenceWords = ({ proof: { pi_a, pi_b, pi_c } }: { proof: ZKProof['proof'] }) => {
        const toWords = (element: string) => {
          const word = ethers.toBeHex(BigInt(element), 64);
          return [ethers.dataSlice(word, 0, 32), ethers.dataSlice(word, 32)];
        };
        return {
          a: pi_a.slice(0, 2).flatMap(toWords),
          b: pi_b.slice(0, 2).flat().flatMap(toWords),
          c: pi_c.slice(0, 2).flatMap(toWords)
        };
      };

      const publish = async (zkp: ZKProof) => {
        vi.spyOn(JsonRpcProvider.prototype, 'getFeeData').mockResolvedValue(
          new ethers.FeeData(1n, 2n, 1n)
        );
        const sent = vi
          .spyOn(TransactionService.prototype, 'sendTransactionRequest')
          .mockResolvedValue({ txnHash: '0xabc' } as never);
        const signer = { estimateGas: async () => 21000n } as unknown as ethers.Signer;
        try {
          await new EthStateStorage(ETH_STATE_CONFIG).publishState(zkp, signer);
          return sent.mock.calls[0][1];
        } finally {
          vi.restoreAllMocks();
        }
      };

      it('sends the StateBls overload, not the BN254 one', async () => {
        const { data } = await publish(proof);
        const blsSelector = blsInterface.getFunction('transitState')!.selector;
        const bn254Selector = new ethers.Interface([BN254_FRAGMENT]).getFunction(
          'transitState'
        )!.selector;
        expect(blsSelector).not.toBe(bn254Selector);
        expect(data!.startsWith(blsSelector)).toBe(true);
      });

      it('calldata decodes to the reference EIP-2537 words of the real proof', async () => {
        const request = await publish(proof);
        const args = blsInterface.parseTransaction({ data: request.data! })!.args;
        const expected = referenceWords(proof);
        const signals = new StateTransitionV4PubSignals().pubSignalsUnmarshal(
          byteEncoder.encode(JSON.stringify(proof.pub_signals))
        );

        expect(args.id).toBe(signals.userId.bigInt());
        expect(args.oldState).toBe(signals.oldUserState.bigInt());
        expect(args.newState).toBe(signals.newUserState.bigInt());
        expect(args.isOldStateGenesis).toBe(true);
        expect(args.a).toHaveLength(4);
        expect(args.b).toHaveLength(8);
        expect(args.c).toHaveLength(4);
        expect(args.a.map((w: bigint) => ethers.toBeHex(w, 32))).toEqual(expected.a);
        expect(args.b.map((w: bigint) => ethers.toBeHex(w, 32))).toEqual(expected.b);
        expect(args.c.map((w: bigint) => ethers.toBeHex(w, 32))).toEqual(expected.c);
      });

      it('keeps the G2 coefficients unswapped, which BN254 would swap', async () => {
        const { data } = await publish(proof);
        const { b } = blsInterface.parseTransaction({ data: data! })!.args;
        const [[c0, c1]] = proof.proof.pi_b;
        const asWords = (element: string) => {
          const w = BigInt(element);
          return [w >> 256n, w & ((1n << 256n) - 1n)];
        };
        expect(b.slice(0, 4)).toEqual([...asWords(c0), ...asWords(c1)]);
        expect(c0).not.toBe(c1);
      });
    });
  });

  describe('on a BN254 identity', () => {
    it('still proves with stateTransition and hands that proof to publishState', async () => {
      const { states, published } = publishedProofs();
      const ctx = await setup(BN254, states);
      const { prover, calls } = capturingProver();

      await ctx.idWallet.transitState(ctx.did, ctx.oldTreeState, true, ethSigner, prover);

      expect(calls.map((c) => c.circuitId)).toEqual([CircuitId.StateTransition]);
      expect(published).toHaveLength(1);
      expect(published[0].proof).toMatchObject({ curve: 'bn128' });
      expect(await nativeProver.verify(published[0], CircuitId.StateTransition)).toBe(true);

      // the unchanged BN254 reader accepts what the wallet produced
      const signals = new StateTransitionPubSignals().pubSignalsUnmarshal(
        byteEncoder.encode(JSON.stringify(published[0].pub_signals))
      );
      expect(signals.oldUserState.bigInt()).toBe(ctx.oldTreeState.state.bigInt());
    });
  });
});
