import { verifyGroth16Proof, ZKProof } from '@iden3/js-jwz';
import { witnessBuilder } from './witness_calculator';
import * as snarkjs from 'snarkjs';
import * as ffjavascript from 'ffjavascript';
import { CircuitLoadMode, ICircuitStorage } from '../../storage';
import { CircuitId, getCurveForCircuitId } from '../../circuits';
import { byteDecoder } from '../../utils';

/**
 * ZKProver is responsible for proof generation and verification
 *
 * @public
 * @interface ZKProver
 */
export interface IZKProver {
  /**
   * generates zero knowledge proof
   *
   * @param {Uint8Array} inputs - inputs that will be used for proof generation
   * @param {string} circuitId - circuit id for proof generation
   * @returns `Promise<ZKProof>`
   */
  generate(inputs: Uint8Array, circuitId: string): Promise<ZKProof>;
  /**
   * verifies zero knowledge proof
   *
   * @param {ZKProof} zkp - zero knowledge proof that will be verified
   * @param {string} circuitId - circuit id for proof verification
   * @returns `Promise<boolean>`
   */
  verify(zkp: ZKProof, circuitId: string): Promise<boolean>;
}

/**
 *  NativeProver service responsible for zk generation and verification of groth16 algorithm; the curve (bn254 or bls12381) is selected by the circuit id
 * @public
 * @class NativeProver
 * @implements implements IZKProver interface
 */
export class NativeProver implements IZKProver {
  constructor(private readonly _circuitStorage: ICircuitStorage) {}

  /**
   * verifies zero knowledge proof
   *
   * @param {ZKProof} zkp - zero knowledge proof that will be verified
   * @param {string} circuitId - circuit id for proof verification
   * @returns `Promise<ZKProof>`
   */
  async verify(zkp: ZKProof, circuitId: CircuitId): Promise<boolean> {
    // Resolved outside the try on purpose: an unknown circuit id is a programming error, not a
    // failed verification. Caught here it would report a valid proof as invalid, and defaulting
    // to BN254 would hash a mistyped V4 id under the wrong curve - the exact silent failure the
    // curve map exists to prevent.
    const curve = getCurveForCircuitId(circuitId);

    try {
      const circuitData = await this._circuitStorage.loadCircuitData(circuitId, {
        mode: CircuitLoadMode.Verification
      });

      if (!circuitData.verificationKey) {
        throw new Error(`verification file doesn't exist for circuit ${circuitId}`);
      }

      return verifyGroth16Proof(
        zkp,
        JSON.parse(byteDecoder.decode(circuitData.verificationKey)),
        curve
      );
    } catch (e) {
      // eslint-disable-next-line no-console
      console.log(e);
      return false;
    }
  }

  /**
   * generates zero knowledge proof
   *
   * @param {Uint8Array} inputs - inputs that will be used for proof generation
   * @param {string} circuitId - circuit id for proof generation
   * @returns `Promise<ZKProof>`
   */
  async generate(inputs: Uint8Array, circuitId: CircuitId): Promise<ZKProof> {
    const curve = getCurveForCircuitId(circuitId);
    const circuitData = await this._circuitStorage.loadCircuitData(circuitId, {
      mode: CircuitLoadMode.Proving
    });
    if (!circuitData.wasm) {
      throw new Error(`wasm file doesn't exist for circuit ${circuitId}`);
    }

    const witnessCalculator = await witnessBuilder(circuitData.wasm.buffer as ArrayBuffer);

    const parsedData = JSON.parse(byteDecoder.decode(inputs));

    const wtnsBytes: Uint8Array = await witnessCalculator.calculateWTNSBin(parsedData, 0);

    if (!circuitData.provingKey) {
      throw new Error(`proving file doesn't exist for circuit ${circuitId}`);
    }
    const { proof, publicSignals } = await snarkjs.groth16.prove(circuitData.provingKey, wtnsBytes);

    // we need to terminate curve manually
    await this.terminateCurve(curve.snarkName);

    return {
      proof,
      pub_signals: publicSignals
    };
  }

  private async terminateCurve(snarkName: string): Promise<void> {
    const curve = await ffjavascript.getCurveFromName(snarkName);
    curve.terminate();
  }
}
