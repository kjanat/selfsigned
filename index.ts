import { normalizeSha2Digest } from 'micro509/crypto';
import {
  exportEncryptedPkcs8Pem, generateKeyPair, importPrivateKeyPemOrThrow,
  importSpkiPemOrThrow, rebindRsaHash, verifyKeyPair, wrapKeyPair
} from 'micro509/keys';
import { OIDS } from 'micro509/oids';
import { unwrap } from 'micro509/result';
import {
  KEY_USAGES, KNOWN_EXTENDED_KEY_USAGES, certificateFingerprint, certificateMatchesPrivateKey,
  createCertificate, createSelfSignedCertificate, generalNameTypeByTagNumber,
  parseCertificatePemOrThrow, parseNameFieldAlias, parseNameFieldOid
} from 'micro509/x509';

import type { EcNamedCurve, KeyAlgorithmInput, KeyPairMaterial, RsaHash, RsaKeyAlgorithmInput } from 'micro509/keys';
import type {
  BasicConstraints, CertificateExtensionsInput, CreateSelfSignedCertificateBase,
  KeyUsage as X509KeyUsage, KnownExtendedKeyUsage, NameAttribute, SubjectAltName
} from 'micro509/x509';

export type CertificateField = { value: string } & (
  { name: string } | { shortName: string } | { type: string }
);

export type TextAltName = { type: 1 | 2 | 6, value: string };
export type IpAltName = { type: 7, ip: string };
export type SubjectAltNameEntry =
  | TextAltName | IpAltName | { type: 7, value: string }
  | { dns: string } | { email: string } | { ip: string } | { uri: string } | { url: string };

export type Algorithm = 'sha256' | 'sha384' | 'sha512' | RsaHash;
export type KeyUsage = X509KeyUsage;
export type Purpose = KnownExtendedKeyUsage;

export interface BasicConstraintsExtension {
  name: 'basicConstraints';
  /** Is this a CA certificate? Defaults to false. */
  cA?: boolean;
  /** Maximum number of intermediate CAs. */
  pathLenConstraint?: number;
  /** Required for certificate-signing CAs. Defaults to true. */
  critical?: boolean;
}

export type KeyUsageExtension = Partial<Record<KeyUsage, boolean>> & {
  name: 'keyUsage';
  critical?: boolean;
  contentCommitment?: boolean;
};

export type ExtKeyUsageExtension = Partial<Record<Purpose, boolean>> & {
  name: 'extKeyUsage';
  critical?: boolean;
};

export interface SubjectAltNameExtension {
  name: 'subjectAltName';
  critical?: boolean;
  altNames: SubjectAltNameEntry[];
}

export type CertificateExtension =
  | BasicConstraintsExtension | KeyUsageExtension | ExtKeyUsageExtension | SubjectAltNameExtension;

export type ValidityOptions =
  | {
      /** Validity in days from {@linkcode CertificateOptions.notBeforeDate | notBeforeDate} (default 365). */
      days?: number;
      notAfterDate?: never;
    }
  | {
      /** End of certificate validity. Omit {@linkcode CertificateOptions.days | days} when setting this date. */
      notAfterDate: Date;
      days?: never;
    };

type RsaOptions = {
  /** RSA is the default. {@linkcode GenerationOptions.clientCertificate | clientCertificate} inherits the main key type. */
  keyType: 'rsa';
  /** RSA key size in bits (default 2048). */
  keySize?: RsaKeyAlgorithmInput['modulusLength'];
  curve?: never;
};

type EcOptions = {
  keyType: 'ec';
  /** EC curve (default P-256). {@linkcode GenerationOptions.clientCertificate | clientCertificate} inherits this setting. */
  curve?: EcNamedCurve;
  keySize?: never;
};

type KeyOptions = RsaOptions | EcOptions;
type SharedOptions<Signer extends KeyOptions = KeyOptions> = ValidityOptions & {
  /** RSA signing digest (default SHA-256). {@linkcode GenerationOptions.clientCertificate | clientCertificate} defaults to the signer's digest. */
  algorithm?: Signer extends EcOptions ? never : Algorithm;
  /** Start of certificate validity (default now). */
  notBeforeDate?: Date;
};

// A supplied CA determines the signing algorithm independently of the subject key.
type EcCertificateOptions = EcOptions & ({ algorithm?: never } | Required<Pick<GenerationOptions, 'ca'>>);
export type CertificateOptions = SharedOptions & (Partial<RsaOptions> | EcCertificateOptions);

export interface GenerationOptions {
  /**
   * Custom extensions. By default the common name is also a DNS alternative name.
   * For {@linkcode SubjectAltNameExtension | subjectAltName}, use {@linkcode TextAltName.value | value}
   * for email (1), DNS (2) and URI (6), and {@linkcode IpAltName.ip | ip} for IPv4 or IPv6 (7).
   * For {@linkcode BasicConstraintsExtension | basicConstraints}, {@linkcode BasicConstraintsExtension.pathLenConstraint | pathLenConstraint}
   * limits the number of intermediate CAs below this CA.
   * Set {@linkcode CertificateExtension.critical | critical} to mark an extension as critical. Basic constraints default to critical.
   * For {@linkcode KeyUsageExtension | keyUsage}, {@linkcode KeyUsageExtension.contentCommitment | contentCommitment}
   * is an alias for {@linkcode KeyUsage | nonRepudiation}.
   * Use {@linkcode KeyUsage | keyCertSign} to sign certificates
   * and {@linkcode KeyUsage | cRLSign} to sign revocation lists.
   * For {@linkcode ExtKeyUsageExtension | extKeyUsage}, {@linkcode Purpose | serverAuth}
   * and {@linkcode Purpose | clientAuth} enable TLS server and client authentication.
   */
  extensions?: CertificateExtension[];
  /** Sign with a CA's PEM private key and certificate. Omit for a self-signed certificate. */
  ca?: { key: string, cert: string };
  /** Encrypt the private key with AES-256-CBC in PKCS#8 format. */
  passphrase?: string;
  /** Generate a client certificate signed by the main key. Pass true for defaults or supply {@linkcode ClientCertificateOptions}. */
  clientCertificate?: boolean | ClientCertificateOptions;
}

export interface ClientSubject {
  /** Client certificate's common name (default "John Doe jdoe123"). */
  cn?: string;
}

export type ClientCertificateOptions<Signer extends KeyOptions = KeyOptions> =
  SharedOptions<Signer> & ClientSubject & Partial<KeyOptions>;

type ClientOptions<Parent extends KeyOptions> = {
  /** @deprecated Use {@linkcode ClientCertificateOptions.cn | clientCertificate.cn} instead. */
  clientCertificateCN?: string;
} & (
  | {
      clientCertificate?: boolean | (ClientCertificateOptions<Parent> & (KeyOptions | Partial<Parent>));
      clientCertificateKeySize?: never;
    }
  | {
      /** @deprecated Use {@linkcode ClientCertificateOptions.keySize | clientCertificate.keySize} instead. */
      clientCertificateKeySize: NonNullable<RsaOptions['keySize']>;
      clientCertificate?: Parent extends RsaOptions
        ? boolean | (ClientCertificateOptions<Parent> & Partial<RsaOptions>)
        : ClientCertificateOptions<Parent> & RsaOptions;
    }
);

type SuppliedKeys = {
  /**
   * Reuse a PEM key pair. Omit {@linkcode CertificateOptions.keyType | keyType},
   * {@linkcode CertificateOptions.keySize | keySize} and {@linkcode CertificateOptions.curve | curve}.
   */
  keyPair: { privateKey: string, publicKey: string };
  keyType?: never;
  keySize?: never;
  curve?: never;
};

export type SelfsignedOptions = SharedOptions & GenerationOptions & (
  | (Partial<RsaOptions> & ClientOptions<RsaOptions> & { keyPair?: never })
  | (EcCertificateOptions & ClientOptions<EcOptions> & { keyPair?: never })
  | (SuppliedKeys & ClientOptions<KeyOptions>)
);

export interface GenerateResult {
  private: string;
  public: string;
  cert: string;
  fingerprint: string;
  clientprivate?: string;
  clientpublic?: string;
  clientcert?: string;
}

type Mutable<T> = { -readonly [K in keyof T]: T[K] };

// Default subject when no attributes are supplied.
const defaultSubject: NameAttribute[] = [
  { type: 'commonName', value: 'example.org' },
  { type: 'country', value: 'US' },
  { type: 'state', value: 'Virginia' },
  { type: 'locality', value: 'Blacksburg' },
  { type: 'organization', value: 'Test' },
  { type: 'organizationalUnit', value: 'Test' }
];

function alternativeName(alt: SubjectAltNameEntry): SubjectAltName {
  if ('ip' in alt) return { type: 'ip', value: alt.ip };
  if ('email' in alt) return { type: 'email', value: alt.email };
  if ('uri' in alt) return { type: 'uri', value: alt.uri };
  if ('url' in alt) return { type: 'uri', value: alt.url };
  if ('dns' in alt) return { type: 'dns', value: alt.dns };
  const type = generalNameTypeByTagNumber(alt.type);
  if (type !== 'email' && type !== 'dns' && type !== 'uri' && type !== 'ip') {
    throw new Error(`Unsupported alternative name type: ${alt.type}`);
  }
  return { type, value: alt.value };
}

/**
 * Convert {@linkcode CertificateExtension} entries to {@linkcode CertificateExtensionsInput}, or use the defaults.
 */
function extensions(input: CertificateExtension[] | undefined, commonName: string): CertificateExtensionsInput {
  if (!input?.length) {
    const subjectAltNames: SubjectAltName[] = [{ type: 'dns', value: commonName }];
    // Allow local connections by hostname or loopback address.
    if (commonName === 'localhost') subjectAltNames.push({ type: 'ip', value: '127.0.0.1' });
    return {
      keyUsage: ['digitalSignature', 'keyEncipherment'],
      extendedKeyUsage: ['serverAuth', 'clientAuth'],
      subjectAltNames
    };
  }

  const result: Mutable<CertificateExtensionsInput> = {};
  const critical: Mutable<NonNullable<CertificateExtensionsInput['critical']>> = {};
  for (const ext of input) {
    const name = ext.name;
    switch (name) {
      case 'basicConstraints':
        result.basicConstraints = { ca: ext.cA ?? false, pathLength: ext.pathLenConstraint } as BasicConstraints;
        critical.basicConstraints = ext.critical;
        break;
      case 'keyUsage':
        result.keyUsage = KEY_USAGES.filter(flag => ext[flag] ||
          (flag === 'nonRepudiation' && ext.contentCommitment));
        critical.keyUsage = ext.critical ?? false;
        break;
      case 'extKeyUsage':
        result.extendedKeyUsage = KNOWN_EXTENDED_KEY_USAGES.filter(flag => ext[flag]);
        critical.extendedKeyUsage = ext.critical;
        break;
      case 'subjectAltName':
        result.subjectAltNames = ext.altNames.map(alternativeName);
        critical.subjectAltNames = ext.critical;
        break;
      default:
        console.warn(`Unknown extension "${name}" ignored`);
    }
  }
  return { ...result, critical };
}

function digest(algorithm?: Algorithm): RsaHash | undefined {
  if (algorithm === undefined) return;
  const hash = typeof algorithm === 'string' && normalizeSha2Digest(algorithm);
  if (!hash) throw new Error(`Unsupported signing algorithm: ${algorithm}`);
  return hash;
}

function keyAlgorithm(
  options: Partial<KeyOptions>,
  hash?: RsaHash,
  parent?: { key: CryptoKey, clientCertificateKeySize?: RsaOptions['keySize'] }
): KeyAlgorithmInput {
  const parentCurve = parent?.key.algorithm.name === 'ECDSA'
    ? (parent.key.algorithm as EcKeyAlgorithm & { namedCurve: EcNamedCurve }).namedCurve
    : undefined;
  const keyType = options.keyType ?? (parentCurve ? 'ec' : 'rsa');
  const keySize = options.keySize ?? parent?.clientCertificateKeySize;
  const prefix = parent ? 'clientCertificate.' : '';
  if (keyType === 'ec') {
    if (keySize !== undefined) {
      const field = options.keySize === undefined ? 'clientCertificateKeySize' : `${prefix}keySize`;
      throw new TypeError(`${field} is only valid for RSA keys`);
    }
    return { kind: 'ecdsa', curve: options.curve ?? parentCurve };
  }
  if (keyType !== 'rsa') throw new TypeError(`Unsupported ${prefix}keyType: ${keyType}`);
  if (options.curve !== undefined) throw new TypeError(`${prefix}curve is only valid for EC keys`);
  return { kind: 'rsa', modulusLength: keySize, hash };
}

async function importKeyPair(options: SuppliedKeys, hash?: RsaHash): Promise<KeyPairMaterial> {
  for (const field of ['keyType', 'keySize', 'curve'] as const) {
    if (options[field] !== undefined) throw new TypeError(`Cannot specify ${field} with keyPair`);
  }
  const { keyPair } = options;
  const publicKey = await bindRsaHash(await importSpkiPemOrThrow(keyPair.publicKey), hash);
  const privateKey = await importPrivateKeyPemOrThrow(keyPair.privateKey,
    publicKey.algorithm.name === 'RSASSA-PKCS1-v1_5' ? { kind: 'rsa', hash } : undefined);
  unwrap(await verifyKeyPair(publicKey, privateKey));
  return wrapKeyPair(publicKey, privateKey);
}

async function bindRsaHash(key: CryptoKey, hash?: RsaHash) {
  return hash && key.algorithm.name === 'RSASSA-PKCS1-v1_5'
    ? unwrap(await rebindRsaHash(key, hash))
    : key;
}

async function issue(input: CreateSelfSignedCertificateBase, options: SelfsignedOptions) {
  const hash = digest(options.algorithm);
  const source = options.keyPair === undefined
    ? { algorithm: keyAlgorithm(options, hash) }
    : { keyPair: await importKeyPair(options, hash) };
  const ca = options.ca && parseCertificatePemOrThrow(options.ca.cert);
  const mainIsEc = source.keyPair
    ? source.keyPair.privateKey.algorithm.name === 'ECDSA'
    : options.keyType === 'ec';
  const signerIsEc = ca ? ca.publicKeyAlgorithmOid === OIDS.ecPublicKey : mainIsEc;
  if (hash && signerIsEc) throw new TypeError('algorithm is only valid for RSA signing keys');

  const client = options.clientCertificate;
  if (mainIsEc && client && client !== true && client.algorithm !== undefined) {
    throw new TypeError('clientCertificate.algorithm is only valid for RSA signing keys');
  }
  if (!ca || !options.ca) return createSelfSignedCertificate({ ...input, ...source });

  const key = await importPrivateKeyPemOrThrow(options.ca.key,
    ca.publicKeyAlgorithmOid === OIDS.rsaEncryption ? { kind: 'rsa', hash } : undefined);
  if (!await certificateMatchesPrivateKey(ca, key)) {
    throw new Error('CA certificate and private key do not match');
  }
  const keyPair = source.keyPair ?? await generateKeyPair(source.algorithm);
  const certificate = await createCertificate({
    ...input, issuerCertificate: ca, publicKey: keyPair.publicKey, signerPrivateKey: key
  });
  return { certificate, keyPair };
}

function validity({ notBeforeDate: notBefore, notAfterDate, days }: SharedOptions, prefix = '') {
  if (days !== undefined && notAfterDate !== undefined) {
    throw new TypeError(`Specify either ${prefix}days or ${prefix}notAfterDate, not both`);
  }
  return notAfterDate === undefined ? { notBefore, days: days ?? 365 } : { notBefore, notAfter: notAfterDate };
}

/**
 * Generate a self-signed or CA-signed certificate and its PEM keys.
 * @param attrs - Subject attributes ({@linkcode CertificateField}) in RDN order.
 * @param options - Certificate generation options ({@linkcode SelfsignedOptions}).
 * @returns A {@linkcode GenerateResult} with the certificate, PEM keys and {@linkcode GenerateResult.fingerprint | fingerprint}.
 *
 * @example
 * // Self-signed certificate
 * const pems = await generate();
 *
 * @example
 * // Custom extensions
 * const local = await generate([{ name: 'commonName', value: 'localhost' }], {
 *   extensions: [
 *     { name: 'basicConstraints', cA: false },
 *     { name: 'keyUsage', digitalSignature: true, keyEncipherment: true },
 *     { name: 'subjectAltName', altNames: [
 *       { type: 2, value: 'localhost' },
 *       { type: 7, ip: '127.0.0.1' },
 *       { type: 7, ip: '::1' }
 *     ] }
 *   ]
 * });
 *
 * @example
 * // CA-signed certificate
 * import { readFileSync } from 'node:fs';
 * const leaf = await generate([{ name: 'commonName', value: 'example.com' }], {
 *   ca: {
 *     key: readFileSync('ca.key', 'utf8'),
 *     cert: readFileSync('ca.crt', 'utf8')
 *   }
 * });
 */
export async function generate(attrs?: CertificateField[] | null, options: SelfsignedOptions = {}): Promise<GenerateResult> {
  // Passing true uses the default client certificate options.
  const client = options.clientCertificate === true ? {} : options.clientCertificate;
  const serverValidity = validity(options);
  const clientValidity = client ? validity(client, 'clientCertificate.') : undefined;
  const subject = attrs?.map(attr => {
    const field = 'name' in attr ? attr.name : 'shortName' in attr ? attr.shortName : attr.type;
    const type = parseNameFieldOid(field) ?? parseNameFieldAlias(field);
    if (!type) throw new Error(`Unsupported subject attribute: ${field}`);
    return { type, value: attr.value };
  }) ?? defaultSubject;
  // Use the common name for the default DNS alternative name.
  const commonName = subject.find(attr => attr.type === 'commonName')?.value || 'localhost';
  const { certificate, keyPair: pair } = await issue({
    subject,
    validity: serverValidity,
    extensions: extensions(options.extensions, commonName)
  }, options);
  // The fingerprint is the SHA-1 hash of the encoded certificate.
  const { colonHex } = await certificateFingerprint(certificate.der, 'SHA-1');
  const result: GenerateResult = {
    private: options.passphrase
      ? await exportEncryptedPkcs8Pem(pair.privateKey, { password: options.passphrase })
      : await pair.exportPkcs8Pem(),
    public: await pair.exportSpkiPem(),
    cert: certificate.pem,
    fingerprint: colonHex.toLowerCase()
  };

  if (client) {
    const clientAlgorithm = keyAlgorithm(client, undefined, {
      key: pair.publicKey, clientCertificateKeySize: options.clientCertificateKeySize
    });
    const signerPrivateKey = await bindRsaHash(pair.privateKey, digest(client.algorithm));
    const clientKeys = await generateKeyPair(clientAlgorithm);
    const cn = client.cn || options.clientCertificateCN || 'John Doe jdoe123';
    // Sign the client certificate with the main private key, even when a CA signed the main certificate.
    const clientCert = await createCertificate({
      subject: subject.map(attr => attr.type === 'commonName' ? { ...attr, value: cn } : attr),
      issuerCertificate: certificate.der, publicKey: clientKeys.publicKey,
      signerPrivateKey, validity: clientValidity
    });
    result.clientcert = clientCert.pem;
    result.clientprivate = await clientKeys.exportPkcs8Pem();
    result.clientpublic = await clientKeys.exportSpkiPem();
  }
  return result;
}

export default { generate };
