import forge from 'node-forge';
import { trustedRoots } from './trustList.ts';

export interface TrustedRoot {
  subject: string;
  sha256: string;
}

/** Result of checking a certificate against the trusted root list. */
export interface TrustStatus {
  trusted: boolean;
  /** Root subject when trusted. */
  root?: string;
  /** Why it is not trusted (only when trusted=false). */
  reason?: 'not-in-list' | 'self-signed-but-unknown' | 'issued-by-trusted-root';
}

const TRUSTED = trustedRoots;

/**
 * SHA-256 fingerprint (lowercase hex) of a PEM certificate's original DER bytes.
 * Hashes the base64-decoded PEM body directly (not forge's re-serialization),
 * so it matches openssl's `-fingerprint -sha256` and the trust list exactly.
 */
export function certSha256(pem: string): string {
  const b64 = pem
    .replace(/-----BEGIN CERTIFICATE-----/, '')
    .replace(/-----END CERTIFICATE-----/, '')
    .replace(/\s+/g, '');
  const der = forge.util.decode64(b64);
  return forge.md.sha256.create().update(der).digest().toHex();
}

/** Subject DN of a PEM certificate, in "C=US, O=X, CN=Y" form. */
export function certSubject(pem: string): string {
  const cert = forge.pki.certificateFromPem(pem);
  return formatName(cert.subject);
}

function formatName(name: forge.pki.Certificate['subject']): string {
  const parts: string[] = [];
  for (const key of ['C', 'O', 'OU', 'CN', 'ST', 'L']) {
    const f = name.getField(key);
    if (f && f.value) parts.push(`${key}=${f.value}`);
  }
  return parts.join(', ');
}

/**
 * Is this certificate a trusted root CA (present in the bundled trust list)?
 * Matched by SHA-256 fingerprint first, then by subject DN as a fallback for
 * roots whose exact bytes differ (e.g. re-issued with different key size).
 */
export function isTrustedRoot(pem: string): TrustStatus {
  let fp: string;
  let subject: string;
  try {
    fp = certSha256(pem);
    subject = certSubject(pem);
  } catch {
    return { trusted: false, reason: 'not-in-list' };
  }

  const byFingerprint = TRUSTED.find((r) => r.sha256 === fp);
  if (byFingerprint) return { trusted: true, root: byFingerprint.subject };

  const bySubject = TRUSTED.find((r) => r.subject === subject);
  if (bySubject) return { trusted: true, root: bySubject.subject };

  return { trusted: false, reason: 'not-in-list' };
}

/**
 * Full trust assessment for a certificate in a chain.
 * - Trusted root (in list): "trusted root CA provider", no private-key check.
 * - Issued by a trusted root: trusted via its issuer (e.g. a DigiCert intermediate).
 * - Self-signed but not in list: flagged as an unknown self-signed root.
 * - Otherwise: issued by an untrusted CA.
 */
export function assessTrust(pem: string, isSelfSigned: boolean): TrustStatus {
  const root = isTrustedRoot(pem);
  if (root.trusted) return root;
  if (isSelfSigned) return { trusted: false, reason: 'self-signed-but-unknown' };

  // Not a root itself: check whether its issuer is a trusted root.
  try {
    const cert = forge.pki.certificateFromPem(pem);
    const issuer = formatName(cert.issuer);
    const issuerTrusted = TRUSTED.find((r) => r.subject === issuer);
    if (issuerTrusted) return { trusted: true, root: issuerTrusted.subject, reason: 'issued-by-trusted-root' };
  } catch {
    /* unparseable: fall through */
  }
  return { trusted: false, reason: 'not-in-list' };
}