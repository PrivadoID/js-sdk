import {
  Claim,
  Id,
  SchemaHash,
  ClaimOptions,
  ElemBytes,
  NetworkId,
  DidMethod,
  Blockchain,
  buildDIDType,
  getDateFromUnixTimestamp
} from '@iden3/js-iden3-core';
import {
  Hash,
  hashElems,
  str2Bytes,
  ZERO_HASH,
  Merkletree,
  InMemoryDB,
  Proof
} from '@iden3/js-merkletree';
import { Hex, poseidon, PrivateKey, Signature } from '@iden3/js-crypto';
import { BN254, coreCurveFor, type Curve, TreeState } from '../../src/circuits';
import {
  jubjubKeyApiForCurve,
  poseidonForCurve,
  type JubjubPrivateKey,
  type JubjubSignature
} from '../../src/kms';
import { curveFromName } from '../../src/storage';
import { Merklizer } from '@iden3/js-jsonld-merklization';

/**
 * The js-merkletree curve of the same name. Each of the three iden3 libraries declares its
 * own `Curve` class, so the bridge is always by name — `coreCurveFor` does the same for
 * js-iden3-core.
 */
const mtCurveFor = (curve: Curve) => curveFromName(curve.name);

const TestClaimDocument = `{
  "@context": [
    "https://www.w3.org/2018/credentials/v1",
    "https://w3id.org/citizenship/v1",
    "https://w3id.org/security/bbs/v1"
  ],
  "id": "https://issuer.oidp.uscis.gov/credentials/83627465",
  "type": ["VerifiableCredential", "PermanentResidentCard"],
  "issuer": "did:example:489398593",
  "identifier": 83627465,
  "name": "Permanent Resident Card",
  "description": "Government of Example Permanent Resident Card.",
  "issuanceDate": "2019-12-03T12:19:52Z",
  "expirationDate": "2029-12-03T12:19:52Z",
  "credentialSubject": {
    "id": "did:example:b34ca6cd37bbf23",
    "type": ["PermanentResident", "Person"],
    "givenName": "JOHN",
    "familyName": "SMITH",
    "gender": "Male",
    "image": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAgAAAAIAQMAAAD+wSzIAAAABlBMVEX///+/v7+jQ3Y5AAAADklEQVQI12P4AIX8EAgALgAD/aNpbtEAAAAASUVORK5CYII",
    "residentSince": "2015-01-01",
    "lprCategory": "C09",
    "lprNumber": "999-999-999",
    "commuterClassification": "C1",
    "birthCountry": "Bahamas",
    "birthDate": "1958-07-17"
  }
}`;

export function authClaimFromPubKey(x: bigint, y: bigint): Claim {
  const schemaHash = new SchemaHash(Hex.decodeString('cca3371a6cb1b715004407e325bd993c'));
  // NOTE: We take nonce as hash of public key to make it random
  // We don't use random number here because this test vectors will be used for tests
  // and have randomization inside tests is usually a bad idea

  const revNonce = poseidon.hash([x]);
  return Claim.newClaim(
    schemaHash,
    ClaimOptions.withIndexDataInts(x, y),
    ClaimOptions.withRevocationNonce(revNonce)
  );
}

export function authV2ClaimFromPubKey(x: bigint, y: bigint, curve: Curve = BN254): Claim {
  const schemaHash = new SchemaHash(SchemaHash.authSchemaHash.bytes);

  // NOTE: We take nonce as hash of public key to make it random
  // We don't use random number here because this test vectors will be used for tests
  // and have randomization inside tests is usually a bad idea
  const revNonce = poseidonForCurve(curve).hash([x]);
  const claim = Claim.newClaim(schemaHash, ClaimOptions.withRevocationNonce(revNonce));
  // not `ClaimOptions.withIndexDataInts`, which range-checks against the BN254 modulus with
  // no way to say otherwise: a BLS12-381 public key coordinate is above it about half the
  // time and would be rejected. `Curve.setIndexDataInts` is the same write against the right
  // field.
  coreCurveFor(curve).setIndexDataInts(claim, x, y);
  return claim;
}

export function claimsIndexValueHashes(c: Claim): { indexHash: bigint; valueHash: bigint } {
  const { index, value } = c.rawSlots();
  const indexHash = poseidon.hash(ElemBytes.elemBytesToInts(index));

  const valueHash = poseidon.hash(ElemBytes.elemBytesToInts(value));
  return { indexHash, valueHash };
}

/*
This method is to generate auth claim, identity, all its trees, state
and sign a challenge with the claim private key.
*/
export async function authClaimFullInfo(
  privKeyHex: string,
  challenge: bigint
): Promise<{
  id: Id;
  claim: Claim;
  state: Hash;
  claimsTree: Merkletree;
  revTree: Merkletree;
  rootsTree: Merkletree;
  claimEntryMTP: Proof;
  claimNonRevMTP: Proof;
  challengeSignature: Signature;
}> {
  const data = await generate(privKeyHex);

  //Proof claim exists
  const { indexHash } = await claimsIndexValueHashes(data.authClaim);
  const claimEntryMTP = await data.claimsTree.generateProof(
    indexHash,
    await data.claimsTree.root()
  );

  //Proof claim not revoked
  const revNonce = data.authClaim.getRevocationNonce();
  const revNonceInt = BigInt(revNonce);
  const root = await data.revTree.root();
  const claimNonRevMTP = await data.revTree.generateProof(revNonceInt, root);

  //Calculate state
  const state = await calcStateFromRoots(data.claimsTree, data.revTree, data.rootsTree);

  //Calculate signature
  const challengeSignature = await data.privateKey.signPoseidon(challenge);

  return {
    id: data.identity,
    claim: data.authClaim,
    state,
    claimsTree: data.claimsTree,
    revTree: data.revTree,
    rootsTree: data.rootsTree,
    claimEntryMTP: claimEntryMTP.proof,
    claimNonRevMTP: claimNonRevMTP.proof,
    challengeSignature
  };
}

export async function generate(privKeyHex: string): Promise<{
  identity: Id;
  claimsTree: Merkletree;
  revTree: Merkletree;
  rootsTree: Merkletree;
  authClaim: Claim;
  privateKey: PrivateKey;
}> {
  // extract pubKey
  const privateKey: PrivateKey = new PrivateKey(Hex.decodeString(privKeyHex));
  const pubKey = privateKey.public();
  const x = pubKey.p[0];
  const y = pubKey.p[1];

  // init claims tree
  const claimsTree = new Merkletree(new InMemoryDB(str2Bytes('')), true, 40);
  // create auth claim
  const authClaim = authClaimFromPubKey(x, y);

  // add auth claim to claimsMT
  const { indexHash, valueHash } = claimsIndexValueHashes(authClaim);
  await claimsTree.add(indexHash, valueHash);
  const ctr = await claimsTree.root();
  const state = poseidon.hash([ctr.bigInt(), BigInt(0), BigInt(0)]);
  // create new identity
  const identity = Id.idGenesisFromIdenState(
    buildDIDType(DidMethod.Iden3, Blockchain.Polygon, NetworkId.Amoy),
    state
  );

  const revTree = new Merkletree(new InMemoryDB(str2Bytes('')), true, 40);
  const rootsTree = new Merkletree(new InMemoryDB(str2Bytes('')), true, 40);

  return { identity, claimsTree, revTree, rootsTree, authClaim, privateKey };
}

async function calcStateFromRoots(claimsTree: Merkletree, ...args: Merkletree[]): Promise<Hash> {
  let revTreeRoot = ZERO_HASH.bigInt();
  let rootsTreeRoot = ZERO_HASH.bigInt();
  if (args.length > 0) {
    const root = await args[0].root();
    revTreeRoot = root.bigInt();
  }
  if (args.length > 1) {
    const root = await args[1].root();
    rootsTreeRoot = root.bigInt();
  }
  const root = await claimsTree.root();
  const state = await hashElems([root.bigInt(), revTreeRoot, rootsTreeRoot]);
  return state;
}

/**
 * A test identity with its three trees and its auth claim.
 *
 * Parameterized over the curve rather than forked for BLS12-381: every layer here — the
 * key class, the Poseidon used for the revocation nonce, the claim slot range check, the
 * claim hashes, the merkle trees, the iden state and the genesis id — has a curve-specific
 * implementation, and each one silently assumes BN254 if it is not told otherwise. The
 * curve defaults to BN254, so existing callers are unaffected.
 */
export class IdentityTest {
  id!: Id;
  clt!: Merkletree;
  ret!: Merkletree;
  rot!: Merkletree;
  authClaim!: Claim;
  pk!: JubjubPrivateKey;
  readonly curve: Curve;

  /**
   *
   */
  constructor(privKHex: string, curve: Curve = BN254) {
    this.curve = curve;
    this.pk = jubjubKeyApiForCurve(curve).privateKeyFromBytes(Hex.decodeString(privKHex));
  }

  private get core() {
    return coreCurveFor(this.curve);
  }

  async addClaim(claim: Claim) {
    // add claim to claimsMT
    const { hi, hv } = this.core.hiHv(claim);
    await this.clt.add(hi, hv);
  }

  async claimMTPRaw(claim: Claim): Promise<{ proof: Proof; value: bigint }> {
    const { hi } = this.core.hiHv(claim);
    return await this.clt.generateProof(hi);
  }

  async claimRevMTPRaw(claim: Claim): Promise<{ proof: Proof; value: bigint }> {
    const revNonce = claim.getRevocationNonce();
    return await this.ret.generateProof(revNonce);
  }

  signClaim(claim: Claim): JubjubSignature {
    const { hi, hv } = this.core.hiHv(claim);

    const commonHash = poseidonForCurve(this.curve).hash([hi, hv]);

    return this.pk.signPoseidon(commonHash);
  }

  signBJJ(int: bigint): JubjubSignature {
    return this.pk.signPoseidon(int);
  }

  static async newIdentity(privKHex: string, curve: Curve = BN254): Promise<IdentityTest> {
    const it = new IdentityTest(privKHex, curve);
    const mtCurve = mtCurveFor(curve);
    // init claims tree
    it.clt = new Merkletree(new InMemoryDB(str2Bytes('')), true, 40, mtCurve);
    it.ret = new Merkletree(new InMemoryDB(str2Bytes('')), true, 40, mtCurve);
    it.rot = new Merkletree(new InMemoryDB(str2Bytes('')), true, 40, mtCurve);

    // extract pubKey
    const { x, y } = extractPubXY(privKHex, curve);

    // create auth claim
    const authClaim = authV2ClaimFromPubKey(x, y, curve);
    it.authClaim = authClaim;

    // add auth claim to claimsMT
    const { hi, hv } = it.core.hiHv(authClaim);

    await it.clt.add(hi, hv);

    const state = await it.state();

    it.id = idFromState(state.bigInt(), curve);

    return it;
  }

  async state(): Promise<Hash> {
    const clt = await this.clt.root();
    const ret = await this.ret.root();
    const rot = await this.rot.root();

    const state = this.core.idenState(clt.bigInt(), ret.bigInt(), rot.bigInt());
    const hash = Hash.fromBigInt(state, mtCurveFor(this.curve));
    return hash;
  }
}

export function extractPubXY(
  privKHex: string,
  curve: Curve = BN254
): { key: JubjubPrivateKey; x: bigint; y: bigint } {
  const api = jubjubKeyApiForCurve(curve);
  const k = api.privateKeyFromBytes(Hex.decodeString(privKHex));
  const [x, y] = api.xy(k.public());
  return { key: k, x, y };
}

export function idFromState(state: bigint, curve: Curve = BN254): Id {
  const typ = buildDIDType(DidMethod.Iden3, Blockchain.ReadOnly, NetworkId.NoNetwork);
  // create new identity
  return coreCurveFor(curve).idGenesisFromIdenState(typ, state);
}

export async function defaultJSONUserClaim(subject: Id): Promise<{ mz: Merklizer; claim: Claim }> {
  const mz = await Merklizer.merklizeJSONLD(TestClaimDocument);

  const schemaHash = new SchemaHash(Hex.decodeString('ce6bb12c96bfd1544c02c289c6b4b987'));
  const nonce = BigInt(10);

  const claim = Claim.newClaim(
    schemaHash,
    ClaimOptions.withIndexId(subject),
    ClaimOptions.withExpirationDate(getDateFromUnixTimestamp(1669884010)), //Thu Dec 01 2022 08:40:10 GMT+0000
    ClaimOptions.withRevocationNonce(nonce),
    ClaimOptions.withIndexMerklizedRoot((await mz.root()).bigInt())
  );

  return { mz, claim };
}

export const getTreeState = async (it: IdentityTest): Promise<TreeState> => ({
  state: await it.state(),
  claimsRoot: await it.clt.root(),
  revocationRoot: await it.ret.root(),
  rootOfRoots: await it.rot.root()
});

export const userPK = '28156abe7fe2fd433dc9df969286b96666489bac508612d0e16593e944c4f69f';
export const issuerPK = '21a5e7321d0e2f3ca1cc6504396e6594a2211544b08c206847cdee96f832421a';
export const timestamp = 1642074362;

export function defaultUserClaim(subject: Id): Claim {
  const dataSlotA = ElemBytes.fromInt(BigInt(10));
  const nonce = BigInt(1);
  const schemaHash = new SchemaHash(Hex.decodeString('ce6bb12c96bfd1544c02c289c6b4b987'));
  const claim = Claim.newClaim(
    schemaHash,
    ClaimOptions.withIndexId(subject),
    ClaimOptions.withIndexData(dataSlotA, new ElemBytes()),
    ClaimOptions.withExpirationDate(getDateFromUnixTimestamp(1669884010)), //Thu Dec 01 2022 08:40:10 GMT+0000
    ClaimOptions.withRevocationNonce(nonce)
  );

  return claim;
}

export function prepareIntArray(arr: bigint[], length: number): bigint[] {
  // Add the rest of empty levels to the array
  for (let i = arr.length; i < length; i++) {
    arr.push(BigInt(0));
  }
  return arr;
}

export function mtHashFromStr(hashStr: string): Hash {
  return Hash.fromString(hashStr);
}

export const globalTree = (curve: Curve = BN254) =>
  new Merkletree(new InMemoryDB(str2Bytes('')), true, 64, mtCurveFor(curve));

export const coreSchemaFromStr = (schemaIntString: string) => {
  const schemaInt = BigInt(schemaIntString);
  return SchemaHash.newSchemaHashFromInt(schemaInt);
};
