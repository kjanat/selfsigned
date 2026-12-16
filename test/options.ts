import { generate } from 'selfsigned';

const notBeforeDate = new Date('2028-01-01');
const notAfterDate = new Date('2028-02-01');
generate(null, { notBeforeDate, clientCertificate: { notBeforeDate } });
generate(null, { notBeforeDate, days: 30, clientCertificate: { notBeforeDate, notAfterDate } });
generate(null, { notBeforeDate, notAfterDate, clientCertificate: { notBeforeDate, days: 7 } });

const conflict = { days: 7, notAfterDate };
// @ts-expect-error A server certificate can only have one expiry.
generate(null, conflict);
// @ts-expect-error The same rule applies to client certificates.
generate(null, { clientCertificate: conflict });

generate(null, { keySize: 2048, clientCertificate: { keyType: 'ec', curve: 'P-384' } });
generate(null, { keyType: 'ec', curve: 'P-384', clientCertificate: { curve: 'P-256' } });
generate(null, { keyType: 'ec', clientCertificate: { keyType: 'rsa', keySize: 2048 } });
generate(null, { clientCertificate: true, clientCertificateKeySize: 3072 });
// @ts-expect-error RSA is the default.
generate(null, { curve: 'P-256' });
// @ts-expect-error RSA has no curve.
generate(null, { keyType: 'rsa', curve: 'P-256' });
// @ts-expect-error EC uses a curve instead of a modulus length.
generate(null, { keyType: 'ec', keySize: 2048 });
// @ts-expect-error Client keys inherit RSA by default.
generate(null, { clientCertificate: { curve: 'P-384' } });
// @ts-expect-error Client keys inherit EC from an EC parent.
generate(null, { keyType: 'ec', clientCertificate: { keySize: 2048 } });
// @ts-expect-error Explicit client key type takes precedence.
generate(null, { keyType: 'ec', clientCertificate: { keyType: 'rsa', curve: 'P-384' } });
// @ts-expect-error The deprecated client key size is RSA-only too.
generate(null, { clientCertificate: { keyType: 'ec' }, clientCertificateKeySize: 2048 });

declare const keyPair: { privateKey: string, publicKey: string };
generate(null, { keyPair, algorithm: 'sha384', clientCertificate: true });
generate(null, { keyPair, clientCertificate: { keyType: 'rsa', keySize: 2048 } });
generate(null, { keyPair, clientCertificate: { keyType: 'ec', curve: 'P-384' } });
// @ts-expect-error The supplied keys determine the key type.
generate(null, { keyPair, keyType: 'rsa' });
// @ts-expect-error A supplied key has a fixed size.
generate(null, { keyPair, keySize: 2048 });
// @ts-expect-error A supplied EC key has a fixed curve.
generate(null, { keyPair, curve: 'P-384' });

declare const ca: { cert: string, key: string };
generate(null, { keyType: 'rsa', algorithm: 'sha384' });
generate(null, { keyType: 'ec', ca, algorithm: 'sha384' });
generate(null, { keyType: 'rsa', clientCertificate: { keyType: 'ec', algorithm: 'sha512' } });
// @ts-expect-error The EC signing curve selects the digest.
generate(null, { keyType: 'ec', algorithm: 'sha256' });
// @ts-expect-error An EC parent signs the client even when the client has an RSA key.
generate(null, { keyType: 'ec', clientCertificate: { keyType: 'rsa', algorithm: 'sha256' } });
// @ts-expect-error The CA only signs the main certificate.
generate(null, { keyType: 'ec', ca, clientCertificate: { algorithm: 'sha384' } });
