import * as bn254 from '@iden3/js-crypto';
import * as bls12381 from '@iden3/js-crypto/bls12381';
import { checkBigIntInField } from '@iden3/js-iden3-core';
import { KmsKeyType } from '../store/types';

/** A Jubjub-style private key, identical on both curves. */
export interface JubjubPrivateKey {
  hex(): string;
  public(): JubjubPublicKey;
  signPoseidon(msg: bigint): JubjubSignature;
}

export interface JubjubPublicKey {
  hex(): string;
  compress(): Uint8Array;
  verifyPoseidon(msg: bigint, sig: JubjubSignature): boolean;
}

export interface JubjubSignature {
  compress(): Uint8Array;
}

/**
 * Adapter over the BabyJubJub (BN254) and Jubjub (BLS12-381) key classes of
 * @iden3/js-crypto. It hides how the two differ: the field check, the static
 * constructor names and the shape of the public key point.
 */
export interface JubjubKeyApi {
  keyType: KmsKeyType;
  privateKeyFromBytes(buf: Uint8Array): JubjubPrivateKey;
  publicKeyFromHex(hex: string): JubjubPublicKey;
  signatureFromCompressed(buf: Uint8Array): JubjubSignature;
  xy(pub: JubjubPublicKey): [bigint, bigint];
  inField(v: bigint): boolean;
}

export const JUBJUB_BN254: JubjubKeyApi = {
  keyType: KmsKeyType.BabyJubJub,
  privateKeyFromBytes: (buf) => new bn254.PrivateKey(buf),
  publicKeyFromHex: (hex) => bn254.PublicKey.newFromHex(hex),
  signatureFromCompressed: (buf) => bn254.Signature.newFromCompressed(buf),
  xy: (pub) => {
    const [x, y] = (pub as bn254.PublicKey).p;
    return [x, y];
  },
  inField: checkBigIntInField
};

export const JUBJUB_BLS12381: JubjubKeyApi = {
  keyType: KmsKeyType.JubjubBls12381,
  privateKeyFromBytes: (buf) => new bls12381.PrivateKey(buf),
  publicKeyFromHex: (hex) => bls12381.PublicKey.fromHex(hex),
  signatureFromCompressed: (buf) => bls12381.Signature.fromCompressed(buf),
  xy: (pub) => {
    const { x, y } = (pub as bls12381.PublicKey).p;
    return [x, y];
  },
  // bls12381 exports no field helper; Q is the scalar field modulus (not ORDER / SUB_ORDER)
  inField: (v) => v >= 0n && v < bls12381.Q
};
