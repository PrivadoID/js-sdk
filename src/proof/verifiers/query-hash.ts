import { SchemaHash } from '@iden3/js-iden3-core';
import { BN254, type Curve } from '../../circuits/curves';
import { defaultValueArraySize, prepareCircuitArrayValues } from '../../circuits';
import { poseidonForCurve } from '../../kms';

/**
 * Elements absorbed per permutation. Six is the widest Poseidon available
 * on-chain, and it is what the circuits pass to `SpongeHash`.
 */
const QUERY_HASH_FRAME_SIZE = 6;

/** Poseidon over 1 to 16 field elements, of whichever curve the circuit uses. */
type PoseidonHash = (inputs: bigint[]) => bigint;

/**
 * Poseidon sponge over `inputs`, `frameSize` elements per permutation.
 *
 * Mirrors `SpongeHash` in `circuits/lib/utils/spongeHash.circom`: the first
 * permutation absorbs `frameSize` elements, and each later one absorbs the
 * previous digest plus `frameSize - 1` more, with the tail zero-padded. Built
 * on `hash` alone so it works on any curve, which is what lets the BLS12-381
 * query hash be computed without a Poseidon byte sponge on that curve.
 *
 * Carries no padding rule and no length encoding, exactly as the circuit does,
 * so inputs that differ only in trailing zeros absorb to the same digest. Safe
 * here only because {@link calculateQueryHashV3} pads every value array to
 * `defaultValueArraySize` before calling it, and binds the real length through
 * `valueArraySize`. Exported so that contract can be tested on each curve.
 */
export const spongeHash = (hash: PoseidonHash, inputs: bigint[], frameSize: number): bigint => {
  if (frameSize < 2 || frameSize > 16) {
    throw new Error('incorrect frame size');
  }

  let frame: bigint[] = new Array(frameSize).fill(0n);
  let dirty = false;
  let result!: bigint;
  let k = 0;

  for (const input of inputs) {
    dirty = true;
    frame[k] = input;
    if (k === frameSize - 1) {
      result = hash(frame);
      dirty = false;
      frame = new Array(frameSize).fill(0n);
      frame[0] = result;
      k = 1;
    } else {
      k++;
    }
  }

  if (dirty) {
    result = hash(frame);
  }
  if (!result) {
    throw new Error('hash is undefined');
  }
  return result;
};

/**
 * The two-permutation query hash the `QueryHash` template computes, over
 * whichever field `hash` works in. V3 and V4 share one template in the
 * circuits, so they share this layout and differ only in the curve.
 */
const queryHash = (
  hash: PoseidonHash,
  values: bigint[],
  schema: SchemaHash,
  slotIndex: string | number,
  operator: string | number,
  claimPathKey: string | number,
  valueArraySize: string | number,
  merklized: string | number,
  isRevocationChecked: string | number,
  verifierID: string | number,
  nullifierSessionID: string | number
): bigint => {
  const expValue = prepareCircuitArrayValues(values, defaultValueArraySize);
  const valueHash = spongeHash(hash, expValue, QUERY_HASH_FRAME_SIZE);

  const firstPartQueryHash = hash([
    schema.bigInt(),
    BigInt(slotIndex),
    BigInt(operator),
    BigInt(claimPathKey),
    BigInt(merklized),
    valueHash
  ]);

  return hash([
    firstPartQueryHash,
    BigInt(valueArraySize),
    BigInt(isRevocationChecked),
    BigInt(verifierID),
    BigInt(nullifierSessionID),
    0n
  ]);
};

/** Query hash of the V2 circuits, which are compiled over BN254. */
export function calculateQueryHashV2(
  values: bigint[],
  schema: SchemaHash,
  slotIndex: string | number,
  operator: string | number,
  claimPathKey: string | number,
  claimPathNotExists: string | number
): bigint {
  const hash = poseidonForCurve(BN254).hash;
  const expValue = prepareCircuitArrayValues(values, 64);
  const valueHash = spongeHash(hash, expValue, QUERY_HASH_FRAME_SIZE);
  return hash([
    schema.bigInt(),
    BigInt(slotIndex),
    BigInt(operator),
    BigInt(claimPathKey),
    BigInt(claimPathNotExists),
    valueHash
  ]);
}

/**
 * Query hash of the V3 and V4 circuits.
 *
 * Both families reach the same `QueryHash` template, so the curve is the only
 * thing that separates them: the V3 circuits are compiled over BN254 and the V4
 * circuits over BLS12-381. Pass the curve the circuit was compiled over, which
 * `getCurveForCircuitId` resolves from a circuit id. The hash must land in that
 * circuit's field, or verification fails against a correct proof.
 */
export function calculateQueryHashV3(
  values: bigint[],
  schema: SchemaHash,
  slotIndex: string | number,
  operator: string | number,
  claimPathKey: string | number,
  valueArraySize: string | number,
  merklized: string | number,
  isRevocationChecked: string | number,
  verifierID: string | number,
  nullifierSessionID: string | number,
  curve: Curve = BN254
): bigint {
  return queryHash(
    poseidonForCurve(curve).hash,
    values,
    schema,
    slotIndex,
    operator,
    claimPathKey,
    valueArraySize,
    merklized,
    isRevocationChecked,
    verifierID,
    nullifierSessionID
  );
}
