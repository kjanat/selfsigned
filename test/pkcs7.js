import assert from 'node:assert/strict';
import selfsigned from 'selfsigned';
import * as pkcs7 from 'selfsigned/pkcs7';

describe('selfsigned/pkcs7', function () {
  it('exports createPkcs7 separately from generate', function () {
    assert.deepEqual(Object.keys(pkcs7), ['createPkcs7']);
    assert.equal('createPkcs7' in selfsigned, false);
  });

  it('accepts a certificate generated through the default export', async function () {
    const { cert } = await selfsigned.generate(null, { keyType: 'ec' });
    assert.match(pkcs7.createPkcs7(cert), /^-----BEGIN PKCS7-----/);
  });

  it('rejects invalid PEM', function () {
    assert.throws(() => pkcs7.createPkcs7('invalid'), { code: 'invalid_certificate' });
  });
});
