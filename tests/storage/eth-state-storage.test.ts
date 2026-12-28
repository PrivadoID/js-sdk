import { describe, it, expect, vi, beforeEach } from 'vitest';
import { DID } from '@iden3/js-iden3-core';

import {
  EthStateStorage,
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

vi.mock('ethers', () => ({
  Contract: MockContract,
  JsonRpcProvider: MockJsonRpcProvider
}));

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

    it('refuses a BLS12-381 proof before the contract is touched', async () => {
      await expect(ethStateStorage.publishState(proofOn('bls12381'), signer)).rejects.toThrow(
        VerifiableConstants.ERRORS.STATE_PUBLISH_BLS12381_UNSUPPORTED
      );
      expect(mockContract.connect).not.toHaveBeenCalled();
      expect(mockContract.transitState.estimateGas).not.toHaveBeenCalled();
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
