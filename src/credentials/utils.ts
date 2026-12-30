import { DID } from '@iden3/js-iden3-core';
import { W3CCredential } from '../verifiable';
import { BN254, type Curve } from '../circuits/curves';
import { jubjubKeyApiForCurve, KmsKeyId, keyPath } from '../kms';

/**
 * Retrieves the user DID from a given credential.
 * If the credential does not have a credentialSubject.id property, the issuer DID is returned.
 * If the credentialSubject.id is not a string, an error is thrown.
 * @param issuerDID The DID of the issuer.
 * @param credential The credential object.
 * @returns The user DID parsed from the credential.
 * @throws Error if the credentialSubject.id is not a string.
 */
export const getUserDIDFromCredential = (issuerDID: DID, credential: W3CCredential) => {
  if (!credential.credentialSubject.id) {
    return issuerDID;
  }

  if (typeof credential.credentialSubject.id !== 'string') {
    throw new Error('credential subject `id` is not a string');
  }
  return DID.parse(credential.credentialSubject.id);
};

/**
 * Resolves the KMS key an Auth BJJ Credential was issued for.
 *
 * Both the key type and the compressed-point hex that make up the key path are
 * curve specific, and an Auth BJJ Credential carries nothing that tells the two
 * curves apart: same `AuthBJJCredential` type, same schema, and the coordinate
 * ranges of the two scalar fields overlap, so the point itself cannot be used to
 * guess. The curve therefore has to be supplied; it defaults to BN254, which is
 * what every credential issued before BLS12-381 support is.
 *
 * @param credential - the Auth BJJ Credential
 * @param {Curve} [curve] - curve the credential's key lives on, BN254 by default
 * @returns the KMS key id
 */
export const getKMSIdByAuthCredential = (
  credential: W3CCredential,
  curve: Curve = BN254
): KmsKeyId => {
  if (!credential.type.includes('AuthBJJCredential')) {
    throw new Error("can't sign with not AuthBJJCredential credential");
  }
  const x = credential.credentialSubject['x'] as string;
  const y = credential.credentialSubject['y'] as string;

  const keyApi = jubjubKeyApiForCurve(curve);
  const pb = keyApi.publicKeyFromXY(BigInt(x), BigInt(y));
  const kp = keyPath(keyApi.keyType, pb.hex());
  return { type: keyApi.keyType, id: kp };
};
