/**
 * Circuit-level tests for authV4 and authV4-8-32, the BLS12-381 auth circuits.
 *
 * These mirror auth-v3.test.ts — build a deterministic test identity, marshal the inputs,
 * compare against a committed expectation — and add the check that matters more than the
 * comparison: feeding the marshalled inputs to the circuit's own `circuit.wasm` and seeing
 * witness generation succeed. A snapshot can only say that our output has not changed; the
 * witness says the circuit accepts it.
 *
 * On the expectations. The circuits repo ships a reference input for authV4
 * (build/authV4/input.json). Reproducing it byte for byte needs the private key it was
 * generated with, which is not derivable from the public values in it, and neither of the
 * test keys in utils.ts is that key — their BLS12-381 public keys differ from the one in
 * the reference claim. So the committed files here are snapshots of this SDK's own output,
 * useful only as regression guards. What ties them to the real circuit is the witness test:
 * the structural half of the reference does reproduce, since the reference claim's first
 * word (schema hash and flags) is identical to ours.
 *
 * The circuit artifacts are gitignored — `node scripts/fetch-v4-circuits.mjs` fetches them
 * — so the witness tests are gated on their presence and skip without them.
 */
import { existsSync, readFileSync } from 'fs';
import path from 'path';
import { describe, expect, it } from 'vitest';
import { Id } from '@iden3/js-iden3-core';
import { Hash } from '@iden3/js-merkletree';
import { BLS12381 as MT_BLS12381 } from '@iden3/js-merkletree/bls12381';
import {
  AuthV4Inputs,
  AuthV4PubSignals,
  AuthV4_8_32Inputs,
  BLS12381,
  byteDecoder,
  byteEncoder,
  witnessBuilder
} from '../../src';
import { IdentityTest, globalTree, issuerPK, userPK } from './utils';
import expectedJsonAuthV4 from './data/auth-v4-inputs.json';
import expectedJsonAuthV4_8_32 from './data/auth-v4-8-32-inputs.json';

const CHALLENGE = BigInt(10);
const CIRCUITS_DIR = path.join(__dirname, '../proofs/testdata');

const circuitWasmPath = (circuit: string) => path.join(CIRCUITS_DIR, circuit, 'circuit.wasm');
const haveCircuit = (circuit: string) => existsSync(circuitWasmPath(circuit));

/**
 * Builds the same identity, gist and signature auth-v3.test.ts builds, on BLS12-381.
 * The gist holds a different identity, so the proof of the user is a non-inclusion one and
 * the circuit checks the genesis state instead — which is what makes the genesis id
 * derivation part of what the witness verifies.
 */
const buildAuthInputs = async <T extends AuthV4Inputs>(inputs: T): Promise<T> => {
  const user = await IdentityTest.newIdentity(userPK, BLS12381);
  const user2 = await IdentityTest.newIdentity(issuerPK, BLS12381);

  const gTree = globalTree(BLS12381);
  await gTree.add(user2.id.bigInt(), (await user2.state()).bigInt());
  const globalProof = await gTree.generateProof(user.id.bigInt());

  const authClaimIncMTP = await user.claimMTPRaw(user.authClaim);
  const authClaimNonRevMTP = await user.claimRevMTPRaw(user.authClaim);

  inputs.genesisID = user.id;
  inputs.profileNonce = BigInt(0);
  inputs.authClaim = user.authClaim;
  inputs.authClaimIncMtp = authClaimIncMTP.proof;
  inputs.authClaimNonRevMtp = authClaimNonRevMTP.proof;
  inputs.treeState = {
    state: await user.state(),
    claimsRoot: await user.clt.root(),
    revocationRoot: await user.ret.root(),
    rootOfRoots: await user.rot.root()
  };
  inputs.signature = user.signBJJ(CHALLENGE);
  inputs.challenge = CHALLENGE;
  inputs.gistProof = { root: await gTree.root(), proof: globalProof.proof };

  return inputs;
};

const calculator = async (circuit: string) =>
  witnessBuilder(readFileSync(circuitWasmPath(circuit)));

// The three public signals of authV4, in the order the circuit declares them:
// `component main {public [challenge, gistRoot]} = AuthV4(...)`, with userID the one
// output. Witness slot 0 is the constant 1, so the signals start at 1.
const publicSignalsOf = (witness: bigint[]) => ({
  userID: witness[1],
  challenge: witness[2],
  gistRoot: witness[3]
});

describe.each([
  {
    name: 'auth-v4',
    circuit: 'authV4',
    make: () => new AuthV4Inputs(),
    expected: expectedJsonAuthV4,
    mtLevel: 40,
    mtLevelOnChain: 64
  },
  {
    name: 'auth-v4-8-32',
    circuit: 'authV4-8-32',
    make: () => new AuthV4_8_32Inputs(),
    expected: expectedJsonAuthV4_8_32,
    mtLevel: 8,
    mtLevelOnChain: 32
  }
])('$name', ({ circuit, make, expected, mtLevel, mtLevelOnChain }) => {
  it('TestAuthV4Inputs_InputsMarshal', async () => {
    const inputs = await buildAuthInputs(make());
    expect(inputs.curve.name).toBe('bls12381');
    expect(inputs.getMTLevel()).toBe(mtLevel);
    expect(inputs.getMTLevelOnChain()).toBe(mtLevelOnChain);

    const actualJson = JSON.parse(byteDecoder.decode(inputs.inputsMarshal()));
    expect(actualJson).to.deep.equal(expected);

    // the marshalling really is in the other field: this identity's public key sits above
    // the BN254 modulus, so none of this would have come out of a BN254 build
    expect(BigInt(actualJson.authClaim[2])).toBeGreaterThan(
      21888242871839275222246405745257275088548364400416034343698204186575808495617n
    );
  });

  describe.runIf(haveCircuit(circuit))('against the real circuit', () => {
    it('the circuit is compiled over BLS12-381', async () => {
      // not a formality: if this wasm were a BN254 build, the witness tests below would be
      // proving the wrong thing
      expect((await calculator(circuit)).prime).toBe(BLS12381.modulus);
    });

    it('generates a witness from the marshalled inputs', async () => {
      const inputs = await buildAuthInputs(make());
      const user = inputs.genesisID;
      const witness = await (
        await calculator(circuit)
      ).calculateWitness(JSON.parse(byteDecoder.decode(inputs.inputsMarshal())), true);

      // the circuit accepted the inputs, and read them as we meant them: with profileNonce
      // zero the userID it outputs is the genesis id we derived, which it recomputes from
      // the auth claim, the claims tree root and the iden state — every one of those a
      // BLS12-381 Poseidon away from ours
      const signals = publicSignalsOf(witness);
      expect(signals.userID).toBe(user.bigInt());
      expect(signals.challenge).toBe(CHALLENGE);
      expect(signals.gistRoot).toBe(inputs.gistProof.root.bigInt());
    });

    it('rejects a witness whose challenge signature does not match', async () => {
      // pins that the test above is checking something. One altered signature scalar and
      // the circuit's EdDSA assertion must fail.
      const inputs = await buildAuthInputs(make());
      const marshalled = JSON.parse(byteDecoder.decode(inputs.inputsMarshal()));
      marshalled.challengeSignatureS = (BigInt(marshalled.challengeSignatureS) + 1n).toString();

      await expect((await calculator(circuit)).calculateWitness(marshalled, true)).rejects.toThrow(
        /Assert Failed/
      );
    });
  });
});

describe('the circuit-artifact gate', () => {
  // The other direction — that the gated tests skip rather than fail when the artifacts
  // are missing — was checked by moving tests/proofs/testdata/authV4 aside: the three
  // `against the real circuit` tests for authV4 reported as skipped, authV4-8-32 kept
  // running, and nothing failed.
  it('is false for a circuit whose artifacts are not there', () => {
    expect(haveCircuit('no-such-circuit')).toBe(false);
  });
});

describe('auth-v4 public signals', () => {
  it('authV4Outputs_CircuitUnmarshal', () => {
    const identifier = Id.fromBigInt(
      BigInt('19224224881555258540966250468059781351205177043309252290095510834143232000')
    );
    const challenge = BigInt(1);
    // a GIST root in the upper part of the BLS12-381 field, where no BN254 root can be
    const state = Hash.fromBigInt(BLS12381.modulus - 7n, MT_BLS12381);

    const out = byteEncoder.encode(
      JSON.stringify([
        identifier.bigInt().toString(),
        challenge.toString(),
        state.bigInt().toString()
      ])
    );

    const ao = new AuthV4PubSignals().pubSignalsUnmarshal(out);
    expect(ao.challenge.toString()).to.deep.equal(challenge.toString());
    expect(ao.GISTRoot.bigInt().toString()).to.deep.equal(state.bigInt().toString());
    expect(ao.userID.string()).to.deep.equal(identifier.string());
  });
});
