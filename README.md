# Privado ID JS SDK

SDK to work with Privado ID using JavaScript and TypeScript languages.

## Usage

Installation:

```bash
npm install @0xpolygonid/js-sdk
```

## Circuits

And place actual circuits to `test/proofs/testdata`

```bash
curl -LO https://circuits.privado.id/latest.zip
```

### V4 (BLS12-381) circuits

The V4 circuits are not published at `circuits.privado.id` yet. Until they are, copy them
from a local build of [iden3/circuits](https://github.com/iden3/circuits):

```bash
node scripts/fetch-v4-circuits.mjs
# or, if the build is somewhere else:
CIRCUITS_BUILD_DIR=/path/to/circuits/build node scripts/fetch-v4-circuits.mjs
```

`tests/proofs/v4-e2e.test.ts` skips when they are absent.

#### Known limitations

**Off-chain V4 auth works only against an empty GIST.** `InputGenerator` feeds the GIST proof read
from the deployed GIST contract into the `authV4` witness. That contract's tree is BN254-Poseidon,
while the V4 circuits check the proof with BLS12-381 Poseidon, so the sibling hashes cannot
reproduce the root and witness generation asserts. The one case that does work is an empty GIST:
the all-zero non-inclusion proof is valid under any curve. `tests/proofs/v4-e2e.test.ts`
consequently substitutes a state storage returning `root: 0n, siblings: []`. The same applies to
`verifyState`. Note that `AcceptAuthCircuits`, `DefaultZKPPacker.supportedCircuitIds` and
`getDefaultZKProvingMethodAlg` advertise `authV4` and `authV4-8-32` to peers unconditionally, with
no caveat on the wire - a peer that selects them against a non-empty GIST will see the proof fail
to generate. A BLS12-381 GIST contract is needed before V4 auth is usable in general.

**`JJSignature2026` is not published at `schema.iden3.io` yet.** A BLS12-381 issuer signs the core
claim with a Jubjub key, so `issueCredential` emits a `JJSignature2026` proof rather than
`BJJSignature2021` - both curves compress a signature to the same 64 bytes, and the proof type is
what says which curve to read them on. The SDK carries the context definition for it in
`VerifiableConstants.JSONLD_SCHEMA.IDEN3_PROOFS_DEFINITION_DOCUMENT`, mirroring the
`BJJSignature2021` one, but its `@id` and `@vocab` will not resolve until the real iden3proofs
context is published. `W3CCredential.verifyProof` does verify `JJSignature2026`: each proof suite
declares its curve, and the signature, the claim hash, the issuer tree state and the revocation
proof are all checked on it.

**Consumers need `moduleResolution` of `node16`, `nodenext` or `bundler`.** The emitted
`dist/types/circuits/curves.d.ts` imports from `@iden3/js-jwz/bls12381`, a subpath declared in that
package's `exports` map. The legacy `node10` resolution does not read `exports`, so it cannot
resolve the subpath and reports an error on the import. `skipLibCheck: true` suppresses the error,
but then `BLS12381` is typed as `any`.

**Creating a BLS12-381 identity requires a second `BjjProvider`.** `createIdentity({ curve:
BLS12381 })` resolves its auth key under `KmsKeyType.JubjubBls12381`, which the SDK never registers
for you. A KMS carrying only the usual `KmsKeyType.BabyJubJub` provider fails with a "key provider
not registered" error. Register both:

```typescript
import {
  BjjProvider,
  InMemoryPrivateKeyStore,
  KMS,
  KmsKeyType,
  Sec256k1Provider
} from '@0xpolygonid/js-sdk';

const keyStore = new InMemoryPrivateKeyStore();
const kms = new KMS();
kms.registerKeyProvider(KmsKeyType.BabyJubJub, new BjjProvider(KmsKeyType.BabyJubJub, keyStore));
// required for BLS12-381 (V4) identities
kms.registerKeyProvider(
  KmsKeyType.JubjubBls12381,
  new BjjProvider(KmsKeyType.JubjubBls12381, keyStore)
);
kms.registerKeyProvider(KmsKeyType.Secp256k1, new Sec256k1Provider(KmsKeyType.Secp256k1, keyStore));
```

## Tests

Run unit tests:

```bash
npm run test
```

Note: mtp / sig / auth / rhs files contain integration tests!

To run them, please set following variables:

```bash
export WALLET_KEY="...key in hex format"
export RPC_URL="...url to network rpc node"
export RHS_URL="..reverse hash service url"
export IPFS_URL="url for ipfs"
export STATE_CONTRACT_ADDRESS="state contract address"
export RHS_CONTRACT_ADDRESS="reverse hash service contract address"
```

## Examples

Please see [examples](https://github.com/0xPolygonID/js-sdk-examples) for visit examples information.

## Documentation

### Generate documentation

1. Define path where documentation repository is located, for example:

   ```typescript
   const DOCS_DIR = '../js-sdk-tutorials/docs/api';
   ```

2. ```bash
       npm run tsc:declaration:watch
   ```

3. ```bash
       npm run doc:watch:website
   ```

Documentation can be found [here](https://0xpolygonid.github.io/js-sdk-tutorials/)

## License

js-sdk is part of the 0xPolygonID project copyright 2024 ZKID Labs AG

This project is licensed under either of

- [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0) ([`LICENSE-APACHE`](LICENSE-APACHE))
- [MIT license](https://opensource.org/licenses/MIT) ([`LICENSE-MIT`](LICENSE-MIT))

at your option.
