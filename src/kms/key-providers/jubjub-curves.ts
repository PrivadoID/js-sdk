import * as bn254 from '@iden3/js-crypto';
import * as bls12381 from '@iden3/js-crypto/bls12381';
import { checkBigIntInField } from '@iden3/js-iden3-core';
import { KmsKeyType } from '../store/types';
import { BLS12381, BN254, type Curve } from '../../circuits/curves';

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
  /** The inverse of `xy`: rebuilds a public key from its affine coordinates. */
  publicKeyFromXY(x: bigint, y: bigint): JubjubPublicKey;
  /**
   * The parts of a signature, `[R8.x, R8.y, S]`. What `xy` is for public keys:
   * the root curve spells them `R8` / `S` and holds the point as a pair, the
   * BLS12-381 one spells them `r8` / `s` and holds a `Point`.
   */
  r8s(sig: JubjubSignature): [bigint, bigint, bigint];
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
  publicKeyFromXY: (x, y) => new bn254.PublicKey([x, y]),
  r8s: (sig) => {
    const { R8, S } = sig as bn254.Signature;
    return [R8[0], R8[1], S];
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
  publicKeyFromXY: (x, y) => new bls12381.PublicKey(new bls12381.Point(x, y)),
  r8s: (sig) => {
    const { r8, s } = sig as bls12381.Signature;
    return [r8.x, r8.y, s];
  },
  // bls12381 exports no field helper; Q is the scalar field modulus (not ORDER / SUB_ORDER)
  inField: (v) => v >= 0n && v < bls12381.Q
};

/**
 * The Poseidon statics a curve is guaranteed to have.
 *
 * `hash` is the only one both curves implement. The BN254 Poseidon also carries
 * the byte sponge (`hashBytes`, `hashBytesX`, `spongeHashX`); the BLS12-381 one
 * carries `hashEx`, `hashWithState` and `hashWithStateEx` instead, having lost
 * the sponge in iden3/js-crypto#30. `hashBytes` is therefore optional here, so a
 * call site that wants it has to say what happens on a curve without one.
 */
export type CurvePoseidon = {
  hash: (typeof bn254.Poseidon)['hash'];
  hashBytes?: (typeof bn254.Poseidon)['hashBytes'];
};

/**
 * Selects the Poseidon implementation of a curve.
 *
 * @param curve - the curve, BN254 by default
 * @returns the curve's Poseidon class
 */
export const poseidonForCurve = (curve: Curve = BN254): CurvePoseidon =>
  // compare by name, never by identity: bundles hold private copies of the Curve class
  curve.name === BLS12381.name ? bls12381.Poseidon : bn254.Poseidon;

/**
 * The Poseidon of a curve, proven to carry the byte sponge.
 *
 * Use this instead of `poseidonForCurve` wherever `hashBytes` is needed. On
 * BLS12-381 there is no byte sponge, so how a message folds into that curve's
 * field has no agreed definition yet and this throws rather than guess one.
 *
 * Hashing a *field element* array needs none of this: the query hash builds its
 * sponge out of `hash`, which every curve has. See `proof/verifiers/query-hash`.
 *
 * @param curve - the curve, BN254 by default
 * @returns the curve's Poseidon, byte sponge included
 * @throws if the curve's Poseidon has no byte sponge
 */
export const spongePoseidonForCurve = (curve: Curve = BN254): typeof bn254.Poseidon => {
  const poseidon = poseidonForCurve(curve);
  if (!poseidon.hashBytes) {
    throw new Error(
      `${curve.name} has no Poseidon byte sponge, dropped by iden3/js-crypto#30, so a message ` +
        `cannot be hashed into its field`
    );
  }
  return poseidon as typeof bn254.Poseidon;
};

/**
 * Selects the Jubjub key adapter of a curve.
 *
 * @param curve - the curve, BN254 by default
 * @returns the curve's key adapter
 */
export const jubjubKeyApiForCurve = (curve: Curve = BN254): JubjubKeyApi =>
  curve.name === BLS12381.name ? JUBJUB_BLS12381 : JUBJUB_BN254;
