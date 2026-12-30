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

  it('registers authV4-8-32 under its own header circuitId', async () => {
    await expect(
      proving.getProvingMethod(new ProvingMethodAlg('groth16', 'authV4-8-32'))
    ).resolves.toBeDefined();
  });

  it('still rejects an unregistered circuit', async () => {
    await expect(
      proving.getProvingMethod(new ProvingMethodAlg('groth16', 'authV9'))
    ).rejects.toThrow();
  });
});
