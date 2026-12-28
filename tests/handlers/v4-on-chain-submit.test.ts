/**
 * A contract invoke request for credentialAtomicQueryV4OnChain, from the handler down to the
 * transaction arguments. The prover is mocked: `tests/proofs/v4-e2e.test.ts` covers proving.
 */
import { readFileSync } from 'fs';
import path from 'path';
import { describe, expect, it } from 'vitest';
import { ethers, Wallet } from 'ethers';
import { DID, Id } from '@iden3/js-iden3-core';
import {
  CircuitId,
  ContractInvokeRequest,
  ContractRequestHandler,
  FunctionSignatures,
  IOnChainZKPVerifier,
  IProofService,
  OnChainZKPVerifier,
  PackageManager,
  PlainPacker,
  PROTOCOL_CONSTANTS,
  ZeroKnowledgeProofResponse
} from '../../src';
import { processProofResponse } from '../../src/iden3comm/handlers/common';

const publicSignals: string[] = JSON.parse(
  readFileSync(
    path.join(
      __dirname,
      '../circuits/testdata/v4/credentialAtomicQueryV4OnChain-16-16-64-16-32/public.json'
    ),
    'utf8'
  )
);
// the chain of the identities in the fixture, so that no cross-chain state is resolved
const CHAIN_ID = 80001;

const proof = {
  pi_a: ['1', '2', '1'],
  pi_b: [
    ['3', '4'],
    ['5', '6'],
    ['1', '0']
  ],
  pi_c: ['7', '8', '1'],
  protocol: 'groth16',
  curve: 'bls12381'
};

describe('submitting a V4 on-chain proof', () => {
  for (const circuitId of [
    CircuitId.AtomicQueryV4OnChain,
    'credentialAtomicQueryV4OnChain-16-16-64-16-32'
  ]) {
    it(`encodes a ${circuitId} response as CredentialAtomicQueryV4Validator decodes it`, async () => {
      const userDID = DID.parseFromId(Id.fromBigInt(BigInt(publicSignals[0])));
      const proofService = {
        generateProof: async () => ({ id: 1, circuitId, proof, pub_signals: publicSignals })
      } as unknown as IProofService;
      let zkProofEncoded = '';
      const zkpVerifier = {
        submitResponse: async (...[, txData, responses, authProof]) => {
          const { result } = await OnChainZKPVerifier.prepareTxArgsSubmit(
            'http://resolver.example',
            txData,
            responses,
            authProof
          );
          zkProofEncoded = result.proofs[0].encoded;
          return new Map([['0xtx', { responses }]]);
        }
      } as Partial<IOnChainZKPVerifier> as IOnChainZKPVerifier;
      const packageManager = new PackageManager();
      packageManager.registerPackers([new PlainPacker()]);
      const handler = new ContractRequestHandler(packageManager, proofService, zkpVerifier);

      const request: ContractInvokeRequest = {
        id: 'id',
        thid: 'id',
        typ: PROTOCOL_CONSTANTS.MediaType.PlainMessage,
        type: PROTOCOL_CONSTANTS.PROTOCOL_MESSAGE_TYPE.CONTRACT_INVOKE_REQUEST_MESSAGE_TYPE,
        from: userDID.string(),
        to: userDID.string(),
        body: {
          reason: 'test',
          transaction_data: {
            contract_address: ethers.ZeroAddress,
            method_id: FunctionSignatures.SubmitResponse,
            chain_id: CHAIN_ID
          },
          scope: [{ id: 1, circuitId: CircuitId.AtomicQueryV4OnChain }],
          accept: [`iden3comm/v1;env=${PROTOCOL_CONSTANTS.MediaType.PlainMessage}`]
        }
      };
      await handler.handle(request, { senderDid: userDID, ethSigner: Wallet.createRandom() });

      const [inputs, a, b, c] = ethers.AbiCoder.defaultAbiCoder().decode(
        ['uint256[]', 'uint256[4]', 'uint256[8]', 'uint256[4]'],
        zkProofEncoded
      );
      expect(inputs.map(String)).toEqual(publicSignals);
      // each base field element is a high and a low word, and G2 keeps the snarkjs order
      expect(a.map(Number)).toEqual([0, 1, 0, 2]);
      expect(b.map(Number)).toEqual([0, 3, 0, 4, 0, 5, 0, 6]);
      expect(c.map(Number)).toEqual([0, 7, 0, 8]);
    });
  }

  it('leaves a BN254 response in the uint256[2] layout', () => {
    const bn254: ZeroKnowledgeProofResponse = {
      id: 1,
      circuitId: CircuitId.AtomicQueryV3OnChainStable,
      proof: { ...proof, curve: 'bn128' },
      pub_signals: ['9']
    };
    const [, a, b] = ethers.AbiCoder.defaultAbiCoder().decode(
      ['uint256[]', 'uint256[2]', 'uint256[2][2]', 'uint256[2]'],
      processProofResponse(bn254).zkProofEncoded
    );
    expect(a.map(Number)).toEqual([1, 2]);
    expect(b.map((pair: bigint[]) => pair.map(Number))).toEqual([
      [4, 3],
      [6, 5]
    ]);
  });
});
