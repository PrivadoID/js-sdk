import { describe, expect, it } from 'vitest';
import { DefaultZKPPacker } from '../../src/iden3comm/packers/zkp-default';
import { PackageManager } from '../../src/iden3comm/packageManager';
import { ICircuitStorage } from '../../src/storage';
import { IProofService } from '../../src/proof';
import {
  getDefaultZKProvingMethodAlg,
  parseAcceptProfile
} from '../../src/iden3comm/utils/accept-profile';
import { AcceptAuthCircuits, MediaType } from '../../src/iden3comm/constants';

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
    expect(() => parseAcceptProfile(profile('authV9'))).toThrow(/Circuit 'authV9' not supported/);
  });

  describe('packer support and preference', () => {
    const packer = new DefaultZKPPacker({} as ICircuitStorage, {} as IProofService);

    it('the default packer supports the V4 profiles but not unknown ids', () => {
      expect(packer.isProfileSupported(profile('authV4'))).toBe(true);
      expect(packer.isProfileSupported(profile('authV4-8-32'))).toBe(true);
      expect(packer.isProfileSupported(profile('authV2'))).toBe(true);
      expect(() => packer.isProfileSupported(profile('authV9'))).toThrow(
        /Circuit 'authV9' not supported/
      );
    });

    it('selects V4 when only V4 is accepted', () => {
      const mgr = new PackageManager();
      mgr.registerPackers([packer]);
      expect(MediaType.ZKPMessage).toBe(packer.mediaType());
      expect(getDefaultZKProvingMethodAlg(mgr, undefined, [profile('authV4')]).circuitId).toBe(
        'authV4'
      );
    });

    it('selects authV4-8-32 when only it is accepted, and prefers it to authV4', () => {
      const mgr = new PackageManager();
      mgr.registerPackers([packer]);
      expect(getDefaultZKProvingMethodAlg(mgr, undefined, [profile('authV4-8-32')]).circuitId).toBe(
        'authV4-8-32'
      );
      expect(
        getDefaultZKProvingMethodAlg(mgr, undefined, [profile('authV4'), profile('authV4-8-32')])
          .circuitId
      ).toBe('authV4-8-32');
    });

    it('V3 still wins when both V3 and V4 are accepted', () => {
      const mgr = new PackageManager();
      mgr.registerPackers([packer]);
      const alg = getDefaultZKProvingMethodAlg(mgr, undefined, [
        profile('authV4'),
        profile('authV3')
      ]);
      expect(alg.circuitId).toBe('authV3');
    });
  });
});
