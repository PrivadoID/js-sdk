import { Hex } from '@iden3/js-crypto';
import { Id, buildDIDType, genesisFromEthAddress, DID, BytesHelper } from '@iden3/js-iden3-core';
import { Hash } from '@iden3/js-merkletree';
import { DIDResolutionResult, VerificationMethod, DIDResolutionMetadata } from 'did-resolver';
import { isAddress, keccak256 } from 'ethers';
import { hexToBytes } from './encoding';
import { BN254, coreCurveFor, type Curve } from '../circuits/curves';

/**
 * Supported DID Document Signatures
 */
export enum DIDDocumentSignature {
  EthereumEip712Signature2021 = 'EthereumEip712Signature2021'
}

/**
 * Checks if state is genesis state
 *
 * @param {DID} did - did
 * @param {bigint|string} state  - hash on bigInt or hex string format
 * @param {Curve} [curve] - curve the state is hashed over, BN254 by default
 * @returns boolean
 */
export function isGenesisState(did: DID, state: bigint | string, curve: Curve = BN254): boolean {
  if (typeof state === 'string') {
    state = Hash.fromHex(state).bigInt();
  }
  const id = DID.idFromDID(did);
  return getIsGenesisStateById(id, state, curve);
}

/**
 * Checks if state is genesis state by id
 *
 * @param {Id} id - id
 * @param {bigint} state  - hash as bigint
 * @param {Curve} [curve] - curve the state is hashed over, BN254 by default
 * @returns boolean
 */
export function getIsGenesisStateById(id: Id, state: bigint, curve: Curve = BN254): boolean {
  const { method, blockchain, networkId } = DID.decodePartsFromId(id);
  const type = buildDIDType(method, blockchain, networkId);
  const idFromState = coreCurveFor(curve).idGenesisFromIdenState(type, state);

  return id.bigInt().toString() === idFromState.bigInt().toString();
}

/**
 * Checks if DID is an ethereum identity
 *
 * @param {DID} did - did
 * @returns boolean
 */
export function isEthereumIdentity(did: DID): boolean {
  const issuerId = DID.idFromDID(did);
  try {
    Id.ethAddressFromId(issuerId);
    // is an ethereum identity
    return true;
  } catch {
    // not an ethereum identity (BabyJubJub or other)
    return false;
  }
}

export const buildVerifierId = (
  address: string,
  info: { method: string; blockchain: string; networkId: string }
): Id => {
  address = address.replace('0x', '');
  const ethAddrBytes = Hex.decodeString(address);
  const ethAddr = ethAddrBytes.slice(0, 20);
  const genesis = genesisFromEthAddress(ethAddr);

  const tp = buildDIDType(info.method, info.blockchain, info.networkId);

  return new Id(tp, genesis);
};

export const validateDIDDocumentAuth = async (did: DID, resolverURL: string, state: Hash) => {
  const vm = await resolveDIDDocumentAuth(did, resolverURL, state);
  if (!vm) {
    throw new Error(`can't resolve DID document`);
  }
  // published or genesis
  if (
    !(vm as VerificationMethod & { published: string }).published &&
    !isGenesisState(did, state.bigInt())
  ) {
    throw new Error(`issuer state not published and not genesis`);
  }
};

export const resolveDIDDocumentAuth = async (
  did: DID,
  resolveURL: string,
  state?: Hash
): Promise<VerificationMethod | undefined> => {
  let url = `${resolveURL}/${encodeURIComponent(did.string())}`;
  if (state) {
    url += `?state=${state.hex()}`;
  }
  const resp = await fetch(url);
  const didResolutionRes = (await resp.json()) as DIDResolutionResult;
  return didResolutionRes.didDocument?.verificationMethod?.find(
    (i) => i.type === 'Iden3StateInfo2023'
  );
};

function emptyStateDID(did: DID) {
  const id = DID.idFromDID(did);
  const didType = buildDIDType(
    DID.methodFromId(id),
    DID.blockchainFromId(id),
    DID.networkIdFromId(id)
  );
  const identifier = Id.idGenesisFromIdenState(didType, 0n);
  const emptyDID = DID.parseFromId(identifier);

  return emptyDID;
}

export const resolveDidDocument = async (
  did: DID,
  resolverUrl: string,
  opts?: {
    state?: Hash;
    gist?: Hash;
    signature?: DIDDocumentSignature;
  }
): Promise<DIDResolutionMetadata> => {
  let didString = encodeURIComponent(did.string());
  // for gist resolve we have to `hide` user did (look into resolver implementation)
  const isGistRequest = opts?.gist && !opts.state;
  if (isGistRequest) {
    didString = encodeURIComponent(emptyStateDID(did).string());
  }
  let url = `${resolverUrl}/1.0/identifiers/${didString}`;

  if (opts?.signature) {
    url += `?signature=${opts.signature}`;
  }

  if (opts?.state) {
    url += `${url.includes('?') ? '&' : '?'}state=${opts.state.hex()}`;
  }

  if (opts?.gist) {
    url += `${url.includes('?') ? '&' : '?'}gist=${opts.gist.hex()}`;
  }
  try {
    const resp = await fetch(url);
    const data = await resp.json();
    return data;
  } catch (e) {
    throw new Error(`Failed to resolve DID document for ${did} ${e}`);
  }
};

const _buildDIDFromEthAddress = (didType: Uint8Array, ethAddress: Uint8Array): DID => {
  const genesis = genesisFromEthAddress(ethAddress);
  const identifier = new Id(didType, genesis);
  return DID.parseFromId(identifier);
};

export const buildDIDFromEthPubKey = (didType: Uint8Array, pubKeyEth: string): DID => {
  // Use Keccak-256 hash function to get public key hash
  const hashOfPublicKey = keccak256(hexToBytes(pubKeyEth));
  // Convert hash to buffer
  const ethAddressBuffer = hexToBytes(hashOfPublicKey);
  // Ethereum Address is '0x' concatenated with last 20 bytes
  // of the public key hash
  const ethAddr = ethAddressBuffer.slice(-20);
  return _buildDIDFromEthAddress(didType, ethAddr);
};

export const buildDIDFromEthAddress = (didType: Uint8Array, ethAddress: string): DID => {
  return _buildDIDFromEthAddress(didType, hexToBytes(ethAddress));
};

export const getChallengeFromEthAddress = (address: string): bigint => {
  if (isAddress(address)) {
    return BytesHelper.bytesToInt(hexToBytes(address));
  }

  throw new Error(`Invalid Ethereum address: ${address}`);
};
