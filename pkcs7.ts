import { createPkcs7CertBag } from 'micro509/pkcs';
import { unwrap } from 'micro509/result';

import type { GenerateResult } from './index.js';

/**
 * Create a PKCS#7 certificate bag from a PEM certificate.
 *
 * @param certPem - PEM certificate, such as {@linkcode GenerateResult.cert | pems.cert} or {@linkcode GenerateResult.clientcert | pems.clientcert}.
 * @returns PEM-encoded PKCS#7 certificate bag.
 */
export function createPkcs7(certPem: GenerateResult['cert']): string {
  return unwrap(createPkcs7CertBag([certPem])).pem;
}
