import forge from 'node-forge';

/** Decoded certificate info, plain JSON (webview-safe). */
export interface CertInfo {
  subject: string;
  subjectOrg?: string;
  commonName?: string;
  issuer: string;
  serialNumber: string;
  notBefore: string;
  notAfter: string;
  daysUntilExpiry: number;
  /** Validity status: 'valid' | 'expired' | 'notYetValid'. */
  certStatus: CertStatus;
  /** True when notAfter < now. Kept for back-compat with older callers. */
  expired: boolean;
  isCA: boolean;
  keyAlgorithm: string;
  keyBits: number;
  /** RSA modulus in hex, for keypair matching against a private key. */
  modulusHex?: string;
  sanDns: string[];
  sanIp: string[];
  fingerprints: { sha256: string; sha1: string };
  /** PEM of the cert itself. */
  pem: string;
}

export type CertStatus = 'valid' | 'expired' | 'notYetValid';
export interface KeyInfo {
  algorithm: string;
  bits: number;
  format: string;
  publicKeyFingerprint: string;
  /** RSA modulus in hex, for keypair matching against a certificate. */
  modulusHex?: string;
  pem: string;
}

export type DecodedBlock =
  | { kind: 'certificate'; cert: CertInfo }
  | { kind: 'private_key'; key: KeyInfo };

/** Parse a PEM string into one or more certificate blocks. */
export function decodeCertificates(pem: string): CertInfo[] {
  const out: CertInfo[] = [];
  const re = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(pem)) !== null) {
    try {
      out.push(parseCert(m[0]));
    } catch {
      // Skip malformed blocks; caller surfaces an error lens.
    }
  }
  return out;
}

function parseCert(pem: string): CertInfo {
  const cert = forge.pki.certificateFromPem(pem);
  const der = forge.asn1.toDer(forge.pki.certificateToAsn1(cert));
  const sha256 = forge.md.sha256.create().update(der.data).digest().toHex();
  const sha1 = forge.md.sha1.create().update(der.data).digest().toHex();

  const notBefore: Date = cert.validity.notBefore;
  const notAfter: Date = cert.validity.notAfter;
  const now = Date.now();
  const daysUntilExpiry = Math.floor((notAfter.getTime() - now) / 86400000);
  const certStatus: CertStatus =
    notAfter.getTime() < now ? 'expired' : notBefore.getTime() > now ? 'notYetValid' : 'valid';

  const { dns: sanDns, ip: sanIp } = extractSans(cert);

  return {
    subject: formatName(cert.subject),
    subjectOrg: cert.subject.getField('O')?.value,
    commonName: cert.subject.getField('CN')?.value,
    issuer: formatName(cert.issuer),
    serialNumber: cert.serialNumber,
    notBefore: notBefore.toISOString(),
    notAfter: notAfter.toISOString(),
    daysUntilExpiry,
    certStatus,
    expired: certStatus === 'expired',
    isCA: isCA(cert),
    keyAlgorithm: keyAlgorithmOf(cert.publicKey),
    keyBits: keyBitsOf(cert.publicKey),
    modulusHex: certModulusHex(cert),
    sanDns,
    sanIp,
    fingerprints: { sha256, sha1 },
    pem,
  };
}

interface SanName {
  value: string;
  type: number;
}

function extractSans(cert: forge.pki.Certificate): { dns: string[]; ip: string[] } {
  const dns: string[] = [];
  const ip: string[] = [];
  const san = cert.getExtension({ name: 'subjectAltName' });
  if (san && 'altNames' in san && Array.isArray(san.altNames)) {
    for (const n of san.altNames) {
      if (!isSanName(n)) continue;
      // type 2 = dNSName, anything else = iPAddress/other
      if (n.type === 2) dns.push(n.value);
      else ip.push(n.value);
    }
  }
  return { dns, ip };
}

function isSanName(v: unknown): v is SanName {
  return (
    typeof v === 'object' &&
    v !== null &&
    typeof (v as { value?: unknown }).value === 'string' &&
    typeof (v as { type?: unknown }).type === 'number'
  );
}

function isCA(cert: forge.pki.Certificate): boolean {
  try {
    const e = cert.getExtension({ name: 'basicConstraints' });
    if (!e) return false;
    if ('cA' in e) return Boolean(e.cA);
    return true; // critical CA extension present without explicit cA
  } catch {
    return false;
  }
}

function formatName(name: forge.pki.Certificate['subject']): string {
  const parts: string[] = [];
  for (const key of ['CN', 'O', 'OU', 'ST', 'C']) {
    const f = name.getField(key);
    if (f && f.value) parts.push(`${key}=${f.value}`);
  }
  return parts.join(', ');
}

function keyAlgorithmOf(pub: forge.pki.PublicKey): string {
  if ('n' in pub && pub.n) return 'RSA';
  return 'EC';
}

function keyBitsOf(pub: forge.pki.PublicKey): number {
  if ('n' in pub && pub.n) return pub.n.bitLength();
  return 0;
}

/** RSA modulus of a certificate's public key, hex (undefined for non-RSA). */
export function certModulusHex(cert: forge.pki.Certificate): string | undefined {
  const pub = cert.publicKey;
  if ('n' in pub && pub.n) return pub.n.toString(16);
  return undefined;
}

/**
 * Confirm a private key's modulus matches a certificate's public modulus.
 * Returns 'match' | 'mismatch' | 'unknown' (non-RSA or missing modulus).
 */
export function checkKeyPair(certPem: string, keyPem: string): 'match' | 'mismatch' | 'unknown' {
  try {
    const cert = forge.pki.certificateFromPem(certPem);
    const key = forge.pki.privateKeyFromPem(keyPem);
    const certMod = certModulusHex(cert);
    const keyMod = 'n' in key && key.n ? key.n.toString(16) : undefined;
    if (!certMod || !keyMod) return 'unknown';
    return certMod === keyMod ? 'match' : 'mismatch';
  } catch {
    return 'unknown';
  }
}

/** Decode a PEM private key (PKCS#1, PKCS#8, encrypted). */
export function decodePrivateKey(pem: string): KeyInfo {
  const key = forge.pki.privateKeyFromPem(pem);
  let algorithm = 'unknown';
  let bits = 0;
  if ('n' in key && key.n) {
    algorithm = 'RSA';
    bits = key.n.bitLength();
  } else if ('get' in key) {
    algorithm = 'EC';
  }
  // Derive public key fingerprint for cross-referencing with a cert.
  let pubFp = '';
  let modulusHex: string | undefined;
  if ('n' in key && key.n && 'e' in key && key.e) {
    modulusHex = key.n.toString(16);
    try {
      const pub = forge.pki.setRsaPublicKey(key.n, key.e);
      pubFp = forge.md.sha256.create().update(forge.pki.publicKeyToPem(pub)).digest().toHex();
    } catch {
      /* malformed RSA params: fingerprint skipped */
    }
  }
  return { algorithm, bits, format: 'PEM', publicKeyFingerprint: pubFp, modulusHex, pem };
}