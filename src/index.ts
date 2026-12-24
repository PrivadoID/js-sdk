// authV4 must be registered in the root registry of @iden3/js-jwz, the one Token.parse reads.
// js-jwz's bls12381 entry is a separate bundle with its own registry and cannot do this itself.
// The bundle is a single module, so nothing outside it can call Token.parse until this has run.
import { proving } from '@iden3/js-jwz';
import {
  AuthV4Groth16Alg,
  AuthV4_8_32Groth16Alg,
  provingMethodGroth16AuthV4Instance,
  provingMethodGroth16AuthV4_8_32Instance
} from '@iden3/js-jwz/bls12381';
proving.registerProvingMethod(AuthV4Groth16Alg, () => provingMethodGroth16AuthV4Instance);
proving.registerProvingMethod(AuthV4_8_32Groth16Alg, () => provingMethodGroth16AuthV4_8_32Instance);

export * from './identity';
export * from './credentials';
export * from './kms';
export * from './storage';
export * from './verifiable';
export * from './schema-processor';
export * from './proof';
export * from './iden3comm';
export * from './circuits';
export * from './iden3comm';
export * from './utils';
export * from './blockchain';
import * as core from '@iden3/js-iden3-core';
import * as jsonLDMerklizer from '@iden3/js-jsonld-merklization';
export { core };
export { jsonLDMerklizer };
