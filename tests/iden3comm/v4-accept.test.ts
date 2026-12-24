import { describe, expect, it } from 'vitest';
import { parseAcceptProfile } from '../../src/iden3comm/utils/accept-profile';
import { AcceptAuthCircuits } from '../../src/iden3comm/constants';

const profile = (circuitId: string) =>
  `iden3comm/v1;env=application/iden3-zkp-json;circuitId=${circuitId};alg=groth16`;

describe('iden3comm accepts the V4 auth circuits', () => {
  it('parses an accept profile naming authV4', () => {
    const p = parseAcceptProfile(profile('authV4'));
    expect(p.circuits).toContain('authV4');
    expect(AcceptAuthCircuits.AuthV4).toBe('authV4');
  });

  it('parses an accept profile naming authV4-8-32', () => {
    const p = parseAcceptProfile(profile('authV4-8-32'));
    expect(p.circuits).toContain('authV4-8-32');
    expect(AcceptAuthCircuits.AuthV4_8_32).toBe('authV4-8-32');
  });

  it('still rejects an unknown circuit id', () => {
    expect(() => parseAcceptProfile(profile('authV9'))).toThrow(/not supported/);
  });
});
