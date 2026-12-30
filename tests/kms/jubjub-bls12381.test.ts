import { beforeEach, describe, expect, it } from 'vitest';
import { BytesHelper } from '@iden3/js-iden3-core';
import { Q } from '@iden3/js-crypto/bls12381';
import {
  BjjProvider,
  InMemoryPrivateKeyStore,
  JUBJUB_BLS12381,
  JUBJUB_BN254,
  KmsKeyType,
  bytesToHex
} from '../../src';

const BN254_MODULUS =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
// recorded from the BabyJubJub provider before it was parametrized
const BJJ_SEED_7_PUBLIC_KEY = 'a3fbbae26d7b1df9e1170d810c9f7755b727739290ddc1cfc6495d589d36c990';

const toBytes = (v: bigint) => BytesHelper.intToNBytes(v, 32);

describe('Jubjub BLS12-381 key type', () => {
  const seed = new Uint8Array(32).fill(7);
  // 2^254: >= BN254 modulus, < BLS12-381 modulus, fits in 32 bytes
  const betweenModuli = toBytes(2n ** 254n);
  let provider: BjjProvider;
  let bjjProvider: BjjProvider;

  beforeEach(() => {
    provider = new BjjProvider(KmsKeyType.JubjubBls12381, new InMemoryPrivateKeyStore());
    bjjProvider = new BjjProvider(KmsKeyType.BabyJubJub, new InMemoryPrivateKeyStore());
  });

  it('picks a test value strictly between the two moduli', () => {
    expect(2n ** 254n >= BN254_MODULUS).toBe(true);
    expect(2n ** 254n < Q).toBe(true);
  });

  it('derives a stable public key from a seed', async () => {
    const id = await provider.newPrivateKeyFromSeed(seed);
    expect(id.type).toBe(KmsKeyType.JubjubBls12381);
    expect(id.id.startsWith('Jubjub-BLS12381:')).toBe(true);
    const pub = await provider.publicKey(id);
    expect(pub).toHaveLength(64);
    expect(pub).not.toBe(BJJ_SEED_7_PUBLIC_KEY);
    expect(await provider.publicKey(await provider.newPrivateKeyFromSeed(seed))).toBe(pub);
  });

  it('signs and verifies over the bls12381 field', async () => {
    const id = await provider.newPrivateKeyFromSeed(seed);
    const data = toBytes(123456789n);
    const sig = await provider.sign(id, data);
    expect(await provider.verify(data, bytesToHex(sig), id)).toBe(true);
    expect(await provider.verify(toBytes(123456790n), bytesToHex(sig), id)).toBe(false);
  });

  it('rejects a message outside the bls12381 field', async () => {
    const id = await provider.newPrivateKeyFromSeed(seed);
    await expect(provider.sign(id, toBytes(Q))).rejects.toThrow(/too large/);
    await expect(provider.sign(id, toBytes(Q + 1n))).rejects.toThrow(/too large/);
    await expect(provider.sign(id, new Uint8Array(33))).rejects.toThrow(/too large/);
  });

  it('accepts a message between the BN254 and BLS12-381 moduli that BabyJubJub rejects', async () => {
    const bjjId = await bjjProvider.newPrivateKeyFromSeed(seed);
    await expect(bjjProvider.sign(bjjId, betweenModuli)).rejects.toThrow(/too large/);

    const id = await provider.newPrivateKeyFromSeed(seed);
    const sig = await provider.sign(id, betweenModuli);
    expect(await provider.verify(betweenModuli, bytesToHex(sig), id)).toBe(true);
  });

  it('leaves BabyJubJub behavior unchanged', async () => {
    const id = await bjjProvider.newPrivateKeyFromSeed(seed);
    expect(id.type).toBe(KmsKeyType.BabyJubJub);
    expect(await bjjProvider.publicKey(id)).toBe(BJJ_SEED_7_PUBLIC_KEY);
    const data = toBytes(123456789n);
    const sig = await bjjProvider.sign(id, data);
    expect(await bjjProvider.verify(data, bytesToHex(sig), id)).toBe(true);
  });

  it('rejects key types that are not Jubjub', () => {
    expect(() => new BjjProvider(KmsKeyType.Ed25519, new InMemoryPrivateKeyStore())).toThrow();
  });

  it('xy() returns [x, y] for both curves', async () => {
    for (const api of [JUBJUB_BN254, JUBJUB_BLS12381]) {
      const pub = api.privateKeyFromBytes(seed).public();
      const [x, y] = api.xy(pub);
      expect(typeof x).toBe('bigint');
      expect(typeof y).toBe('bigint');
      expect(api.xy(api.publicKeyFromHex(pub.hex()))).toEqual([x, y]);
    }
    expect(JUBJUB_BN254.inField(Q)).toBe(false);
    expect(JUBJUB_BLS12381.inField(Q - 1n)).toBe(true);
    expect(JUBJUB_BLS12381.inField(-1n)).toBe(false);
  });
});
