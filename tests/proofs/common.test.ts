import { describe, expect, it } from 'vitest';
import { BLS12381, parseQueryMetadata } from '../../src';
import { toGISTProof } from '../../src/proof/common';
import { schemaLoaderForTests } from '../mocks/schema';

describe('parseQueryMetadata', () => {
  const ldContext =
    '{"@context":[{"@version":1.1,"@protected":true,"id":"@id","type":"@type","KYCAgeCredential":{"@id":"https://raw.githubusercontent.com/iden3/claim-schema-vocab/main/schemas/json-ld/kyc-v3.json-ld#KYCAgeCredential","@context":{"@version":1.1,"@protected":true,"id":"@id","type":"@type","kyc-vocab":"https://github.com/iden3/claim-schema-vocab/blob/main/credentials/kyc.md#","xsd":"http://www.w3.org/2001/XMLSchema#","birthday":{"@id":"kyc-vocab:birthday","@type":"xsd:integer"},"documentType":{"@id":"kyc-vocab:documentType","@type":"xsd:integer"}}},"KYCCountryOfResidenceCredential":{"@id":"https://raw.githubusercontent.com/iden3/claim-schema-vocab/main/schemas/json-ld/kyc-v3.json-ld#KYCCountryOfResidenceCredential","@context":{"@version":1.1,"@protected":true,"id":"@id","type":"@type","kyc-vocab":"https://github.com/iden3/claim-schema-vocab/blob/main/credentials/kyc.md#","xsd":"http://www.w3.org/2001/XMLSchema#","countryCode":{"@id":"kyc-vocab:countryCode","@type":"xsd:integer"},"documentType":{"@id":"kyc-vocab:documentType","@type":"xsd:integer"}}}}]}';
  const ipfsNodeURL = process.env.IPFS_URL as string;
  const merklizeOpts = {
    documentLoader: schemaLoaderForTests({
      ipfsNodeURL
    })
  };
  it('parseQueryMetadata with NOOP/SD operators and "" as operatorValue should return 0 arr values', async () => {
    const { values } = await parseQueryMetadata(
      {
        fieldName: '',
        operator: 0,
        operatorValue: ''
      },
      ldContext,
      'KYCAgeCredential',
      merklizeOpts
    );

    expect(values.length).to.be.eq(0);

    const { values: valuesFromSd } = await parseQueryMetadata(
      {
        fieldName: 'credentialSubject.documentType',
        operator: 16,
        operatorValue: ''
      },
      ldContext,
      'KYCAgeCredential',
      merklizeOpts
    );

    expect(valuesFromSd.length).to.be.eq(0);
  });

  it('parseQueryMetadata with NOOP/SD operators and not empty operatorValue should throw', async () => {
    await expect(
      parseQueryMetadata(
        {
          fieldName: '',
          operator: 0,
          operatorValue: '123'
        },
        ldContext,
        'KYCAgeCredential',
        merklizeOpts
      )
    ).rejects.toThrow('operator value should be undefined for 0 operator');

    await expect(
      parseQueryMetadata(
        {
          fieldName: 'credentialSubject.documentType',
          operator: 16,
          operatorValue: '123'
        },
        ldContext,
        'KYCAgeCredential',
        merklizeOpts
      )
    ).rejects.toThrow('operator value should be undefined for 16 operator');
  });
});

describe('toGISTProof', () => {
  it('range checks a state contract proof on the curve it is given', () => {
    // a StateBls value: inside the BLS12-381 field, above the BN254 modulus
    const big = BLS12381.modulus - 1n;
    const stateProof = {
      root: big,
      existence: false,
      siblings: [big],
      index: 0n,
      value: 0n,
      auxExistence: true,
      auxIndex: big,
      auxValue: big
    };

    const { root, proof } = toGISTProof(stateProof, BLS12381);
    expect(root.bigInt()).toBe(big);
    expect(proof.allSiblings()[0].bigInt()).toBe(big);
    expect(proof.nodeAux?.key.bigInt()).toBe(big);
    expect(proof.nodeAux?.value.bigInt()).toBe(big);

    // BN254 stays the default
    expect(() => toGISTProof(stateProof)).toThrow(/bn254 finite field/);
  });
});
