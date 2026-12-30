import { DID, IdPosition, MerklizedRootPosition } from '@iden3/js-iden3-core';
import { BN254, coreCurveFor, type Curve } from '../circuits/curves';
import { SchemaMetadata } from '../schema-processor';
import { SubjectPosition } from '../verifiable';

/**
 * Determines subject position
 *
 * @param {IdPosition} idPosition - index / none / value
 * @returns {SubjectPosition}
 */
export const subjectPositionIndex = (idPosition: IdPosition): SubjectPosition => {
  switch (idPosition) {
    case IdPosition.Index:
      return SubjectPosition.Index;
    case IdPosition.Value:
      return SubjectPosition.Value;
    default:
      return SubjectPosition.None;
  }
};

/**
 * Returns merklized root position based on schema serialization metadata and expected position
 *
 * @param {SchemaMetadata} [metadata] - schema metadata
 * @param {MerklizedRootPosition} [position] - expected mt root position
 * @returns {MerklizedRootPosition}
 */
export const defineMerklizedRootPosition = (
  metadata?: SchemaMetadata,
  position?: MerklizedRootPosition
): MerklizedRootPosition => {
  if (!metadata?.serialization) {
    return MerklizedRootPosition.None;
  }

  if (position != null && position !== MerklizedRootPosition.None) {
    return position;
  }

  return MerklizedRootPosition.Index;
};

/**
 * Returns profile DID based on did and profile nonce
 *
 * The profile id is Poseidon(genesisId, nonce) over the identity's own curve: the V4 circuits
 * recompute it with BLS12-381 Poseidon, so a BLS12-381 identity's profile must be derived the
 * same way or `verifyCredentialSubjectProfile` cannot be satisfied. The default is BN254, so
 * every profile derived before curves existed still resolves to exactly the same DID.
 *
 * @param {DID} [did] - did from which profile will be derived
 * @param {number | string} [profileNonce] - profile nonce
 * @param {Curve} [curve] - curve of the identity, BN254 by default
 * @returns {DID}
 */
export const generateProfileDID = (
  did: DID,
  profileNonce?: number | string,
  curve: Curve = BN254
): DID => {
  const id = DID.idFromDID(did);

  profileNonce = profileNonce ?? 0;

  if (!isBigInt(profileNonce)) {
    throw new Error('profile must be number or decimal string');
  }
  const profile = coreCurveFor(curve).profileId(id, BigInt(profileNonce));
  return DID.parseFromId(profile);
};

const isBigInt = (x: number | string): boolean => {
  try {
    return BigInt(x).toString() === x.toString();
  } catch {
    return false; // conversion to BigInt failed, surely it is not a BigInt
  }
};
