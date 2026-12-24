import * as bn254 from '@iden3/js-crypto';
import * as bls12381 from '@iden3/js-crypto/bls12381';
import { checkBigIntInField, ElemBytes, type Claim } from '@iden3/js-iden3-core';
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
 * The Poseidon class of a curve. Deliberately typed as the BN254 class: the
 * BLS12-381 one is a strict superset (it also has `hashEx`, `hashWithState`
 * and `hashWithStateEx`), so this type exposes only the statics both curves
 * implement and no call site can come to depend on a BLS12-381-only method.
 */
export type CurvePoseidon = typeof bn254.Poseidon;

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
 * Selects the Jubjub key adapter of a curve.
 *
 * @param curve - the curve, BN254 by default
 * @returns the curve's key adapter
 */
export const jubjubKeyApiForCurve = (curve: Curve = BN254): JubjubKeyApi =>
  curve.name === BLS12381.name ? JUBJUB_BLS12381 : JUBJUB_BN254;

/**
 * Hashes a core claim's index and value slots with a curve's Poseidon. `Claim.hiHv` always uses
 * BN254's, which rejects a slot at or above the BN254 modulus, so it cannot hash a BLS12-381 claim.
 *
 * @param claim - the core claim
 * @param curve - the curve the claim is hashed over, BN254 by default
 * @returns the claim's index hash and value hash
 */
export const claimHiHv = (claim: Claim, curve: Curve = BN254): { hi: bigint; hv: bigint } => {
  const poseidon = poseidonForCurve(curve);
  return {
    hi: poseidon.hash(ElemBytes.elemBytesToInts(claim.index)),
    hv: poseidon.hash(ElemBytes.elemBytesToInts(claim.value))
  };
};
