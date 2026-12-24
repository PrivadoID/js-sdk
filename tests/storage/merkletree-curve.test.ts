import { describe, it, expect, beforeEach } from 'vitest';
import { InMemoryMerkleTreeStorage, MerkleTreeType } from '../../src/storage';
import { curveFromName } from '../../src/storage/entities/mt';
import { BLS12381 } from '../../src/circuits/curves';

describe('merkle tree curve', () => {
  let store: InMemoryMerkleTreeStorage;
  beforeEach(() => {
    store = new InMemoryMerkleTreeStorage(40);
  });

  it('records the curve a tree was created with', async () => {
    const [meta] = await store.createIdentityMerkleTrees('did:test:1', BLS12381);
    expect(meta.curve).toBe('bls12381');
    const tree = await store.getMerkleTreeByIdentifierAndType('did:test:1', MerkleTreeType.Claims);
    expect(tree.curve.name).toBe('bls12381');
  });

  it('defaults to bn254 when no curve is given, and writes no curve field', async () => {
    const metas = await store.createIdentityMerkleTrees('did:test:2');
    for (const meta of metas) {
      expect(Object.keys(meta).sort()).toEqual(['identifier', 'treeId', 'type']);
    }
    const tree = await store.getMerkleTreeByIdentifierAndType('did:test:2', MerkleTreeType.Claims);
    expect(tree.curve.name).toBe('bn254');
  });

  it.each([
    [undefined, 'bn254'],
    ['bn254', 'bn254'],
    ['bls12381', 'bls12381']
  ])('resolves a stored curve name %s to %s', (name, expected) => {
    expect(curveFromName(name).name).toBe(expected);
  });

  it('rejects an unknown stored curve name', () => {
    expect(() => curveFromName('p256')).toThrow();
  });

  it('keeps the curve across bindMerkleTreeToNewIdentifier', async () => {
    await store.createIdentityMerkleTrees('did:test:old', BLS12381);
    await store.bindMerkleTreeToNewIdentifier('did:test:old', 'did:test:new');
    const metas = await store.getIdentityMerkleTreesInfo('did:test:new');
    expect(metas.every((m) => m.curve === 'bls12381')).toBe(true);
    const tree = await store.getMerkleTreeByIdentifierAndType('did:test:new', MerkleTreeType.Roots);
    expect(tree.curve.name).toBe('bls12381');
  });
});
