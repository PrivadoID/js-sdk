/**
 * Byte-exact vectors for every SDK surface backed by @noble/curves.
 *
 * Captured on @noble/curves 1.9.2 and held across the 2.x migration. v2 flipped
 * the ECDSA `prehash` default to true, which silently changed p384 signatures
 * and broke secp256k1 verification while still type-checking. These vectors
 * fail loudly if a future bump moves the bytes again.
 */
import { expect, test } from 'vitest';
import {
  Ed25519Provider,
  InMemoryPrivateKeyStore,
  KmsKeyType,
  P384Provider,
  Sec256k1Provider,
  X25519Provider,
  bytesToBase64url,
  bytesToHex,
  extractPublicKeyBytes,
  hexToBytes,
  toPublicKeyJwk
} from '../src';

const seed = (b: number, len = 32) => new Uint8Array(len).fill(b);
const digest = new Uint8Array(32).map((_, i) => (i * 7 + 3) % 256);

const VECTORS: Record<string, unknown> = {
  'secp256k1.keyId': 'Secp256k1:031b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f',
  'secp256k1.publicKey':
    '041b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f70beaf8f588b541507fed6a642c5ab42dfdf8120a7f639de5122d47a69a8e8d1',
  'secp256k1.signature':
    '4a601dadf78f45069650c1309f2d8074a0d26fe33547ddba516ce48334618e317e8f954fdcf8ccd1f1cb9cde439867fe9b4062d8aaa8bb934a7bcba0b10f2463',
  'secp256k1.verify': true,
  'ed25519.keyId': 'Ed25519:8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394',
  'ed25519.publicKey': '8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394',
  'ed25519.signature':
    '13a2770630fcab8e478d9d55b8f73cdd4ae6321ccc10555b60c3a8e8aac33d05da43c3f15f795e2b85214b7f65d5e3ed185b4a82d6743e77ed54250c73663308',
  'ed25519.verify': true,
  'p384.keyId':
    'P-384:03c41da4a2af8dccb4d454d2ee04ed9f7a160cd7d8e7304a711e390a3784c535d51ac0d4ac94de9746750e1147184c4a31',
  'p384.publicKey':
    '03c41da4a2af8dccb4d454d2ee04ed9f7a160cd7d8e7304a711e390a3784c535d51ac0d4ac94de9746750e1147184c4a31',
  'p384.signature':
    '69081384fa1c265ce669bc1b54154b0a79ec94c4d86611d603ca39cf253f0cb6c74d9ac0991511593af7b86aa4c5c4c42c70a43ac9a6932eab9fbd5605be4e24e3bc45c01d197459e7289dee827e8da24b5fe65e0a2ca65f22cf25b4e8b6b39e',
  'p384.verify': true,
  'x25519.keyId': 'X25519:ac01b2209e86354fb853237b5de0f4fab13c7fcbf433a61c019369617fecf10b',
  'x25519.publicKey': 'ac01b2209e86354fb853237b5de0f4fab13c7fcbf433a61c019369617fecf10b',
  'did.extractPublicKeyBytes':
    '041b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f70beaf8f588b541507fed6a642c5ab42dfdf8120a7f639de5122d47a69a8e8d1',
  'did.toPublicKeyJwk.p384':
    '{"kty":"EC","crv":"P-384","alg":"ECDH-ES+A256KW","x":"xB2koq-NzLTUVNLuBO2fehYM19jnMEpxHjkKN4TFNdUawNSslN6XRnUOEUcYTEox","y":"aZX1kK5R5UzEI6bA1j1BtnUEA4qPgE5nuwdtLTGlJkvEA1iZvT-FKXRtXs6duCjJ","ext":true}'
};

const record = async (): Promise<Record<string, unknown>> => {
  const out: Record<string, unknown> = {};

  const k256 = new Sec256k1Provider(KmsKeyType.Secp256k1, new InMemoryPrivateKeyStore());
  const id256 = await k256.newPrivateKeyFromSeed(seed(1));
  out['secp256k1.keyId'] = id256.id;
  out['secp256k1.publicKey'] = await k256.publicKey(id256);
  out['secp256k1.signature'] = bytesToHex(await k256.sign(id256, digest));
  out['secp256k1.verify'] = await k256.verify(
    digest,
    bytesToHex(await k256.sign(id256, digest)),
    id256
  );

  const ed = new Ed25519Provider(KmsKeyType.Ed25519, new InMemoryPrivateKeyStore());
  const idEd = await ed.newPrivateKeyFromSeed(seed(2));
  out['ed25519.keyId'] = idEd.id;
  out['ed25519.publicKey'] = await ed.publicKey(idEd);
  out['ed25519.signature'] = bytesToHex(await ed.sign(idEd, digest));
  out['ed25519.verify'] = await ed.verify(digest, bytesToHex(await ed.sign(idEd, digest)), idEd);

  const p = new P384Provider(new InMemoryPrivateKeyStore());
  const idP = await p.newPrivateKeyFromSeed(seed(3, 48));
  out['p384.keyId'] = idP.id;
  out['p384.publicKey'] = await p.publicKey(idP);
  out['p384.signature'] = bytesToHex(await p.sign(idP, digest));
  out['p384.verify'] = await p.verify(digest, bytesToHex(await p.sign(idP, digest)), idP);

  const x = new X25519Provider(new InMemoryPrivateKeyStore());
  const idX = await x.newPrivateKeyFromSeed(seed(4));
  out['x25519.keyId'] = idX.id;
  out['x25519.publicKey'] = await x.publicKey(idX);

  // did.ts: Point.fromAffine(...).toBytes(false).
  // x/y come from the provider's own uncompressed key (04 || x || y), so the point is on-curve.
  const xy = (out['secp256k1.publicKey'] as string).replace(/^04/, '');
  const vm = {
    id: 'did:example:1#k',
    type: 'EcdsaSecp256k1VerificationKey2019',
    controller: 'did:example:1',
    publicKeyJwk: {
      kty: 'EC',
      crv: 'secp256k1',
      x: bytesToBase64url(hexToBytes(xy.slice(0, 64))),
      y: bytesToBase64url(hexToBytes(xy.slice(64)))
    }
  };
  out['did.extractPublicKeyBytes'] = bytesToHex(
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    extractPublicKeyBytes(vm as any).publicKeyBytes as Uint8Array
  );

  // did.ts: p384.Point.fromHex
  out['did.toPublicKeyJwk.p384'] = JSON.stringify(
    toPublicKeyJwk(out['p384.publicKey'] as string, KmsKeyType.P384)
  );

  return out;
};

test('@noble/curves surfaces produce the pinned bytes', async () => {
  expect(await record()).toEqual(VECTORS);
});
