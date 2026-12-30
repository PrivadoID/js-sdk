import { BLS12381, BN254, type Curve } from '../../circuits/curves';

/**
 * Resolves a persisted curve name to a Curve. Absent means BN254.
 * Throws on an unknown name: that is corrupt metadata, not a BN254 tree.
 *
 * @param name - persisted Curve.name
 * @returns the curve
 */
export const curveFromName = (name?: string): Curve => {
  switch (name) {
    case undefined:
    case BN254.name:
      return BN254;
    case BLS12381.name:
      return BLS12381;
    default:
      throw new Error(`unknown merkle tree curve ${name}`);
  }
};

/**
 * Interface to store metadata about merkle tree
 *
 * @public
 * @interface   IdentityMerkleTreeMetaInformation
 */
export interface IdentityMerkleTreeMetaInformation {
  treeId: string;
  identifier: string;
  type: MerkleTreeType;
  /** Curve.name of the tree's hash curve; absent means BN254 (metadata written before curves existed) */
  curve?: string;
}

/**
 * Type of MerkleTree
 *
 * @enum {number}
 */
export enum MerkleTreeType {
  // Claims is merkle tree type for claims tree
  Claims = 0,
  // Revocations is merkle tree type for revocations tree
  Revocations = 1,
  // Roots is merkle tree type for roots tree
  Roots = 2
}
