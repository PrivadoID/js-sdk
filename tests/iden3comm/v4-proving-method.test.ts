import { describe, it, expect } from 'vitest';
import { proving } from '@iden3/js-jwz';
import { ProvingMethodAlg } from '@iden3/js-jwz';
// Importing the sdk root is the only setup. The registration is a side effect of it.
import '../../src';

describe('authV4 proving method registration', () => {
  it('registers authV4 on a bare import of the sdk', async () => {
    await expect(
      proving.getProvingMethod(new ProvingMethodAlg('groth16', 'authV4'))
    ).resolves.toBeDefined();
  });

  it('supports authV4-8-32 as a subversion of the authV4 method', async () => {
    const method = await proving.getProvingMethod(new ProvingMethodAlg('groth16', 'authV4'));
    expect(method.supportedCircuits).toEqual(['authV4', 'authV4-8-32']);
  });

  it('does not make authV4-8-32 a registry key of its own', async () => {
    // A subversion is a dynamic-proving target (Token.prove/verify check supportedCircuits). It is
    // not a header circuitId that Token.parse can resolve, as for authV3-8-32 which has its own
    // instance. This pins the accepted consequence of not adding a separate V4 8-32 instance.
    await expect(
      proving.getProvingMethod(new ProvingMethodAlg('groth16', 'authV4-8-32'))
    ).rejects.toBeDefined();
  });

  it('still rejects an unregistered circuit', async () => {
    await expect(
      proving.getProvingMethod(new ProvingMethodAlg('groth16', 'authV9'))
    ).rejects.toThrow();
  });
});
