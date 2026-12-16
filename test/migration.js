import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createPrivateKey, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import tls from 'node:tls';
import { OIDS } from 'micro509/oids';
import { parseCertificatePemOrThrow } from 'micro509/x509';
import { generate } from 'selfsigned';

describe('micro509 compatibility', function () {
  it('resolves OIDs alongside short and long attribute names', async function () {
    const { cert } = await generate([
      { type: OIDS.commonName, value: 'localhost' },
      { name: OIDS.givenName, value: 'Ada' },
      { shortName: ' c ', value: 'GB' },
      { name: 'ORGANIZATIONNAME', value: 'Example' }
    ], {
      keyType: 'ec',
      extensions: [
        { name: 'keyUsage', digitalSignature: true },
        { name: 'extKeyUsage', serverAuth: true, ocspSigning: true, critical: true },
        { name: 'subjectAltName', altNames: [{ type: 2, value: 'localhost' }], critical: true }
      ]
    });
    const parsed = parseCertificatePemOrThrow(cert);
    assert.equal(parsed.subject.values.commonName, 'localhost');
    assert.equal(parsed.subject.values.givenName, 'Ada');
    assert.equal(parsed.subject.values.country, 'GB');
    assert.equal(parsed.subject.values.organization, 'Example');
    const critical = new Map(parsed.extensions.map(ext => [ext.oid, ext.critical]));
    assert.equal(critical.get(OIDS.keyUsage), false);
    assert.equal(critical.get(OIDS.extendedKeyUsage), true);
    assert.ok(parsed.extendedKeyUsage.includes('ocspSigning'));
    assert.equal(critical.get(OIDS.subjectAltName), true);
  });

  it('defaults basic constraints to critical and honors a leaf override', async function () {
    for (const options of [{}, { critical: false }, { critical: true }]) {
      const { cert } = await generate(null, {
        keyType: 'ec',
        extensions: [{ name: 'basicConstraints', cA: false, ...options }]
      });
      const parsed = parseCertificatePemOrThrow(cert);
      assert.equal(parsed.basicConstraints.ca, false);
      assert.equal(parsed.extensions.find(ext => ext.oid === OIDS.basicConstraints).critical,
        options.critical ?? true);
    }
  });

  it('requires critical basic constraints for certificate-signing CAs', async function () {
    await assert.rejects(generate(null, {
      keyType: 'ec',
      extensions: [
        { name: 'basicConstraints', cA: true, critical: false },
        { name: 'keyUsage', keyCertSign: true }
      ]
    }), { code: 'extension_must_be_critical' });
  });

  it('allows non-critical basic constraints for a CA restricted to signing CRLs', async function () {
    const { cert } = await generate(null, {
      keyType: 'ec',
      extensions: [
        { name: 'basicConstraints', cA: true, critical: false },
        { name: 'keyUsage', cRLSign: true }
      ]
    });
    const parsed = parseCertificatePemOrThrow(cert);
    assert.equal(parsed.extensions.find(ext => ext.oid === OIDS.basicConstraints).critical, false);
  });

  it('rejects a path length on a non-CA certificate', async function () {
    await assert.rejects(generate(null, {
      keyType: 'ec',
      extensions: [{ name: 'basicConstraints', cA: false, pathLenConstraint: 1 }]
    }), { code: 'path_length_requires_key_cert_sign' });
  });

  it('rejects keyCertSign on a non-CA certificate', async function () {
    await assert.rejects(generate(null, {
      keyType: 'ec',
      extensions: [
        { name: 'basicConstraints', cA: false },
        { name: 'keyUsage', critical: true, keyCertSign: true }
      ]
    }), { code: 'key_cert_sign_requires_ca' });
  });

  it('requires keyCertSign when a CA sets a path length', async function () {
    await assert.rejects(generate(null, {
      keyType: 'ec',
      extensions: [{ name: 'basicConstraints', cA: true, pathLenConstraint: 1 }]
    }), { code: 'path_length_requires_key_cert_sign' });
  });

  it('defaults to RSA SHA-256 and honors a separate client digest', async function () {
    const pems = await generate(null, {
      clientCertificate: { keyType: 'ec', algorithm: 'sha384' }
    });
    const main = parseCertificatePemOrThrow(pems.cert);
    const client = parseCertificatePemOrThrow(pems.clientcert);
    assert.equal(main.signatureAlgorithmOid, OIDS.sha256WithRSAEncryption);
    assert.equal(client.signatureAlgorithmOid, OIDS.sha384WithRSAEncryption);
    assert.deepEqual(main.extensions.filter(ext => ext.critical).map(ext => ext.oid),
      [OIDS.basicConstraints, OIDS.keyUsage]);
    const server = new X509Certificate(pems.cert);
    assert.equal(pems.fingerprint, server.fingerprint.toLowerCase());
    assert.ok(new X509Certificate(pems.clientcert).verify(server.publicKey));
  });

  it('copies the CA subject exactly, including repeated and multi-valued RDNs', async function () {
    const dir = mkdtempSync(join(tmpdir(), 'selfsigned-'));
    try {
      const keyPath = join(dir, 'ca.key');
      const cert = execFileSync('openssl', [
        'req', '-new', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
        '-nodes', '-keyout', keyPath, '-subj', '/OU=First/OU=Second+CN=Test CA',
        '-addext', 'basicConstraints=critical,CA:TRUE'
      ], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
      const key = readFileSync(keyPath, 'utf8');
      const leaf = await generate(null, { keyType: 'ec', ca: { cert, key }, clientCertificate: true });
      const parsed = parseCertificatePemOrThrow(leaf.cert);
      assert.equal(parsed.issuer.derHex, parseCertificatePemOrThrow(cert).subject.derHex);
      assert.equal(parseCertificatePemOrThrow(leaf.clientcert).issuer.derHex, parsed.subject.derHex);
      assert.ok(new X509Certificate(leaf.cert).verify(new X509Certificate(cert).publicKey));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('uses the EC signing curve for both the CA and the leaf', async function () {
    const ca = await generate([{ shortName: 'CN', value: 'Example, Inc.' }], {
      keyType: 'ec', curve: 'P-521',
      extensions: [{ name: 'basicConstraints', cA: true }]
    });
    const leaf = await generate(null, {
      ca: { cert: ca.cert, key: ca.private }
    });
    assert.equal(parseCertificatePemOrThrow(ca.cert).signatureAlgorithmOid, OIDS.ecdsaWithSHA512);
    const parsed = parseCertificatePemOrThrow(leaf.cert);
    assert.equal(parsed.signatureAlgorithmOid, OIDS.ecdsaWithSHA512);
    assert.equal(parsed.issuer.derHex, parseCertificatePemOrThrow(ca.cert).subject.derHex);
    assert.ok(new X509Certificate(leaf.cert).verify(new X509Certificate(ca.cert).publicKey));
  });

  it('defaults to SHA-256 for CA, client and P-256 signatures', async function () {
    const ca = await generate(null, { keyType: 'ec' });
    assert.equal(parseCertificatePemOrThrow(ca.cert).signatureAlgorithmOid, OIDS.ecdsaWithSHA256);
    const credentials = { cert: ca.cert, key: ca.private };
    const leaf = await generate(null, { ca: credentials, clientCertificate: { keyType: 'ec' } });
    assert.equal(parseCertificatePemOrThrow(leaf.cert).signatureAlgorithmOid, OIDS.ecdsaWithSHA256);
    assert.equal(parseCertificatePemOrThrow(leaf.clientcert).signatureAlgorithmOid, OIDS.sha256WithRSAEncryption);
    await assert.rejects(generate(null, { ca: credentials, algorithm: 'sha1' }), /Unsupported signing/);
  });

  it('checks the CA signing key independently of the leaf and client keys', async function () {
    const rsa = await generate();
    const ca = { cert: rsa.cert, key: rsa.private };
    const options = { ca, keyType: 'ec', algorithm: 'sha384' };
    const leaf = await generate(null, options);
    assert.equal(parseCertificatePemOrThrow(leaf.cert).signatureAlgorithmOid, OIDS.sha384WithRSAEncryption);
    await assert.rejects(generate(null, {
      ...options, clientCertificate: { keyType: 'rsa', algorithm: 'sha256' }
    }), /clientCertificate\.algorithm is only valid for RSA signing keys/);

    const ec = await generate(null, { keyType: 'ec' });
    const ecCA = { cert: ec.cert, key: ec.private };
    await assert.rejects(generate(null, { ca: ecCA, algorithm: 'sha384' }), /algorithm is only valid for RSA signing keys/);
    const signed = await generate(null, { ca: ecCA, clientCertificate: { keyType: 'ec', algorithm: 'sha512' } });
    assert.equal(parseCertificatePemOrThrow(signed.clientcert).signatureAlgorithmOid, OIDS.sha512WithRSAEncryption);
  });

  it('rejects digest overrides for imported EC signing keys', async function () {
    const ec = await generate(null, { keyType: 'ec' });
    const keyPair = { privateKey: ec.private, publicKey: ec.public };
    await assert.rejects(generate(null, { keyPair, algorithm: 'sha256' }), /algorithm is only valid for RSA/);
    await assert.rejects(generate(null, {
      keyPair, clientCertificate: { algorithm: 'sha384' }
    }), /clientCertificate\.algorithm is only valid for RSA/);
  });

  it('uses the issuer curve when signing a client certificate', async function () {
    const pems = await generate(null, {
      keyType: 'ec', curve: 'P-384',
      clientCertificate: { curve: 'P-256' }
    });
    const client = parseCertificatePemOrThrow(pems.clientcert);
    assert.equal(client.signatureAlgorithmOid, OIDS.ecdsaWithSHA384);
    assert.ok(new X509Certificate(pems.clientcert).verify(new X509Certificate(pems.cert).publicKey));
  });

  it('imports SEC1 keys and exports encrypted PKCS#8 readable by Node', async function () {
    const original = await generate(null, { keyType: 'ec', curve: 'P-384' });
    const privateKey = createPrivateKey(original.private).export({ type: 'sec1', format: 'pem' });
    const passphrase = 'round-trip';
    const pems = await generate(null, {
      keyPair: { privateKey, publicKey: original.public }, passphrase
    });
    const cert = new X509Certificate(pems.cert);
    assert.equal(pems.public, original.public);
    assert.match(pems.private, /^-----BEGIN ENCRYPTED PRIVATE KEY-----/);
    assert.ok(cert.checkPrivateKey(createPrivateKey({ key: pems.private, passphrase })));
    assert.ok(cert.verify(cert.publicKey));
  });

  it('binds each digest to a reused RSA key independently', async function () {
    const original = await generate();
    const privateKey = createPrivateKey(original.private).export({ type: 'pkcs1', format: 'pem' });
    const keyPair = { privateKey, publicKey: original.public };
    const { cert } = await generate(null, { keyPair });
    assert.equal(parseCertificatePemOrThrow(cert).signatureAlgorithmOid, OIDS.sha256WithRSAEncryption);
    const pems = await generate(null, {
      keyPair, algorithm: 'SHA-512',
      clientCertificate: { keyType: 'ec', algorithm: 'sha384' }
    });
    assert.equal(parseCertificatePemOrThrow(pems.cert).signatureAlgorithmOid, OIDS.sha512WithRSAEncryption);
    assert.equal(parseCertificatePemOrThrow(pems.clientcert).signatureAlgorithmOid, OIDS.sha384WithRSAEncryption);
    const { publicKey } = new X509Certificate(original.cert);
    assert.ok(new X509Certificate(pems.cert).verify(publicKey));
    assert.ok(new X509Certificate(pems.clientcert).verify(publicKey));
  });

  it('rejects key generation options with a supplied key pair', async function () {
    const original = await generate(null, { keyType: 'ec' });
    const keyPair = { privateKey: original.private, publicKey: original.public };
    for (const [field, value] of Object.entries({ keyType: 'ec', keySize: 2048, curve: 'P-256' })) {
      await assert.rejects(generate(null, { keyPair, [field]: value }), {
        name: 'TypeError', message: `Cannot specify ${field} with keyPair`
      });
    }
  });

  it('inherits the supplied EC curve unless the client requests its own key type', async function () {
    const original = await generate(null, { keyType: 'ec', curve: 'P-384' });
    const keyPair = { privateKey: original.private, publicKey: original.public };
    const inherited = await generate(null, { keyPair, clientCertificate: true });
    const client = new X509Certificate(inherited.clientcert);
    assert.equal(client.publicKey.asymmetricKeyDetails.namedCurve, 'secp384r1');
    assert.ok(client.verify(new X509Certificate(original.cert).publicKey));
    await assert.rejects(generate(null, { keyPair, clientCertificate: { keySize: 2048 } }), TypeError);
    const rsa = await generate(null, { keyPair, clientCertificate: { keyType: 'rsa', keySize: 2048 } });
    assert.equal(new X509Certificate(rsa.clientcert).publicKey.asymmetricKeyType, 'rsa');
  });

  it('rejects mismatched key pairs and mismatched CA credentials', async function () {
    const first = await generate(null, { keyType: 'ec' });
    const second = await generate(null, { keyType: 'ec' });
    await assert.rejects(generate(null, {
      keyPair: { privateKey: first.private, publicKey: second.public }
    }), { code: 'key_mismatch' });
    await assert.rejects(generate(null, {
      keyType: 'ec', ca: { cert: first.cert, key: second.private }
    }), /CA certificate and private key do not match/);
  });

  it('supports the webpack-dev-server 5 localhost TLS profile', async function () {
    const pems = await generate([{ name: 'commonName', value: 'localhost' }], {
      algorithm: 'sha256', keySize: 2048,
      extensions: [
        { name: 'basicConstraints', cA: true },
        { name: 'keyUsage', keyCertSign: true, digitalSignature: true,
          nonRepudiation: true, keyEncipherment: true, dataEncipherment: true },
        { name: 'extKeyUsage', serverAuth: true, clientAuth: true,
          codeSigning: true, timeStamping: true },
        { name: 'subjectAltName', altNames: [
          ...['localhost', 'localhost.localdomain', 'lvh.me', '*.lvh.me', '[::1]']
            .map(value => ({ type: 2, value })),
          { type: 7, ip: '127.0.0.1' }, { type: 7, ip: 'fe80::1' }
        ] }
      ]
    });
    const parsed = parseCertificatePemOrThrow(pems.cert);
    assert.deepEqual(parsed.extensions.filter(ext => ext.critical).map(ext => ext.oid), [OIDS.basicConstraints]);
    assert.ok(parsed.basicConstraints.ca);
    assert.ok(parsed.keyUsage.flags.includes('keyCertSign'));
    const server = tls.createServer({ cert: pems.cert, key: pems.private }, socket => socket.end());
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    let socket;
    try {
      socket = tls.connect({
        host: '127.0.0.1', port: server.address().port, servername: 'localhost', ca: pems.cert
      });
      await once(socket, 'secureConnect');
      assert.ok(socket.authorized);
    } finally {
      socket?.destroy();
      server.close();
    }
  });
});
