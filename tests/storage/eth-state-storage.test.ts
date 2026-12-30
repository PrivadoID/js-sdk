import { describe, it, expect, vi, beforeEach } from 'vitest';
import { DID } from '@iden3/js-iden3-core';
import { ethers } from 'ethers';

import {
  BN254,
  EthStateStorage,
  TransactionService,
  EthConnectionConfig,
  VerifiableConstants,
  defaultEthConnectionConfig
} from '../../src';

const { mockContract, MockContract, MockJsonRpcProvider } = vi.hoisted(() => {
  const mockContractObj = {
    getStateInfoByIdAndState: vi.fn(),
    getStateInfoById: vi.fn(),
    getGISTProof: vi.fn(),
    getGISTRootInfo: vi.fn(),
    connect: vi.fn(),
    transitState: {
      estimateGas: vi.fn(),
      populateTransaction: vi.fn()
    },
    // the BLS overload sits beside the BN254 one, so it is only reachable by its full signature
    ['transitState(uint256,uint256,uint256,bool,uint256[4],uint256[8],uint256[4])']: {
      estimateGas: vi.fn(),
      populateTransaction: vi.fn()
    },
    transitStateGeneric: {
      estimateGas: vi.fn(),
      populateTransaction: vi.fn()
    }
  };

  const mockProviderObj = {
    getFeeData: vi.fn().mockResolvedValue({
      maxFeePerGas: 100n,
      maxPriorityFeePerGas: 50n
    })
  };

  return {
    mockContract: mockContractObj,
    mockProvider: mockProviderObj,
    MockContract: function () {
      return mockContractObj;
    },
    MockJsonRpcProvider: function () {
      return mockProviderObj;
    }
  };
});

vi.mock('ethers', async (importOriginal) => ({
  ...(await importOriginal<typeof import('ethers')>()),
  Contract: MockContract,
  JsonRpcProvider: MockJsonRpcProvider
}));

const BLS_TRANSIT_STATE =
  'transitState(uint256,uint256,uint256,bool,uint256[4],uint256[8],uint256[4])';

describe('EthStateStorage', () => {
  let ethStateStorage: EthStateStorage;

  const testConfig: EthConnectionConfig = { ...defaultEthConnectionConfig, chainId: 80002 };

  const testDID = DID.parse(
    'did:polygonid:polygon:amoy:2qQ68JkRcf3xrHPQPWZei3YeVzHPP58wYNxx2mEouR'
  );
  const testId = DID.idFromDID(testDID);
  const testIdBigInt = testId.bigInt();
  const testStateBigInt = 123456789n;

  beforeEach(() => {
    vi.clearAllMocks();
    ethStateStorage = new EthStateStorage(testConfig);
  });

  describe('getStateInfoByIdAndState - Genesis State Caching', () => {
    it('should cache genesis state when called twice', async () => {
      const stateDoesNotExistError = new Error(VerifiableConstants.ERRORS.STATE_DOES_NOT_EXIST);

      mockContract.getStateInfoByIdAndState.mockRejectedValue(stateDoesNotExistError);

      const result1 = await ethStateStorage.getStateInfoByIdAndState(testIdBigInt, testStateBigInt);

      expect(mockContract.getStateInfoByIdAndState).toHaveBeenCalledTimes(1);
      expect(mockContract.getStateInfoByIdAndState).toHaveBeenCalledWith(
        testIdBigInt,
        testStateBigInt
      );

      expect(result1).toEqual({
        id: testIdBigInt,
        state: testStateBigInt,
        replacedByState: 0n,
        createdAtTimestamp: 0n,
        replacedAtTimestamp: 0n,
        createdAtBlock: 0n,
        replacedAtBlock: 0n
      });

      const result2 = await ethStateStorage.getStateInfoByIdAndState(testIdBigInt, testStateBigInt);

      expect(mockContract.getStateInfoByIdAndState).toHaveBeenCalledTimes(1);

      expect(result2).toEqual(result1);
    });
  });
  describe('publishState - proof curve', () => {
    // the shape snarkjs writes: `curve` names the field the circuit is compiled over
    const proofOn = (curve: 'bn128' | 'bls12381') => ({
      proof: {
        pi_a: ['1', '2', '1'],
        pi_b: [
          ['3', '4'],
          ['5', '6'],
          ['1', '0']
        ],
        pi_c: ['7', '8', '1'],
        protocol: 'groth16',
        curve
      },
      pub_signals: [testIdBigInt.toString(), '1', '2', '1']
    });
    const signer = {} as never;

    const blsTransitState = mockContract[BLS_TRANSIT_STATE];
    const word = (n: bigint) => ethers.toBeHex(n, 32);

    it('sends a BLS12-381 proof to StateBls.transitState, by its full signature', async () => {
      const reached = new Error('reached the contract');
      blsTransitState.estimateGas.mockRejectedValue(reached);

      await expect(ethStateStorage.publishState(proofOn('bls12381'), signer)).rejects.toBe(reached);
      expect(blsTransitState.estimateGas).toHaveBeenCalledWith(
        testIdBigInt.toString(),
        '1',
        '2',
        true,
        [word(0n), word(1n), word(0n), word(2n)],
        [
          ...[3n, 4n, 5n, 6n].flatMap((n) => [word(0n), word(n)]) // G2 keeps (c0, c1), no swap
        ],
        [word(0n), word(7n), word(0n), word(8n)]
      );
      expect(mockContract.transitState.estimateGas).not.toHaveBeenCalled();
    });

    it('publishes a BLS12-381 state above the BN254 modulus', async () => {
      const bnModulus = BN254.modulus;
      const bigState = (bnModulus + 1n).toString();
      const gas = 21000n;
      blsTransitState.estimateGas.mockResolvedValue(gas);
      blsTransitState.populateTransaction.mockResolvedValue({ to: '0x1', data: '0x' });
      const sent = vi
        .spyOn(TransactionService.prototype, 'sendTransactionRequest')
        .mockResolvedValue({ txnHash: '0xabc' } as never);

      const bls = proofOn('bls12381');
      const hash = await ethStateStorage.publishState(
        { ...bls, pub_signals: [testIdBigInt.toString(), bigState, bigState, '0'] },
        signer
      );
      expect(hash).toBe('0xabc');
      expect(blsTransitState.estimateGas.mock.calls[0].slice(1, 4)).toEqual([
        bigState,
        bigState,
        false
      ]);

      // the same state is not a BN254 field element
      await expect(
        ethStateStorage.publishState(
          { ...proofOn('bn128'), pub_signals: [testIdBigInt.toString(), bigState, bigState, '0'] },
          signer
        )
      ).rejects.toThrow();
      expect(mockContract.transitState.estimateGas).not.toHaveBeenCalled();
      sent.mockRestore();
    });

    it('still sends a BN254 proof to State.transitState', async () => {
      mockContract.connect.mockReturnValue(mockContract);
      const reached = new Error('reached the contract');
      mockContract.transitState.estimateGas.mockRejectedValue(reached);

      await expect(ethStateStorage.publishState(proofOn('bn128'), signer)).rejects.toBe(reached);
      expect(mockContract.transitState.estimateGas).toHaveBeenCalledWith(
        testIdBigInt.toString(),
        '1',
        '2',
        true,
        ['1', '2'],
        [
          ['4', '3'],
          ['6', '5']
        ],
        ['7', '8']
      );
    });

    it('treats a proof with no curve as BN254, as every proof was before', async () => {
      mockContract.connect.mockReturnValue(mockContract);
      const reached = new Error('reached the contract');
      mockContract.transitState.estimateGas.mockRejectedValue(reached);
      const { curve: _curve, ...bnProof } = proofOn('bn128').proof;

      await expect(
        ethStateStorage.publishState({ ...proofOn('bn128'), proof: bnProof }, signer)
      ).rejects.toBe(reached);
    });
  });
});
