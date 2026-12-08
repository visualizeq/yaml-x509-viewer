import forge from 'node-forge';
import type { CertInfo } from './decoder.ts';
import { trustedRoots, type TrustedRoot } from './trustList.ts';

export type { TrustedRoot };

/** Result of checking a certificate against the trusted root list. */
export interface TrustStatus {
  trusted: boolean;
  /** Root subject when trusted. */
  root?: string;
  /** Why the status is what it is. */
  reason?: 'not-in-list' | 'self-signed-but-unknown' | 'issued-by-trusted-root' | 'issued-by-trusted-root-via-chain';
}

/** Fingerprint → subject, for O(1) exact match. */
const BY_FINGERPRINT = new Map(trustedRoots.map((r) => [r.sha256, r.subject]));
/** Subject DNs present in the list, for the DN fallback and issuer check. */
const BY_SUBJECT = new Set(trustedRoots.map((r) => r.subject));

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

  const byFingerprint = BY_FINGERPRINT.get(fp);
  if (byFingerprint !== undefined) return { trusted: true, root: byFingerprint };

  if (BY_SUBJECT.has(subject)) return { trusted: true, root: subject };

  return { trusted: false, reason: 'not-in-list' };
}

/**
 * Full trust assessment for a certificate in a chain.
 * - Trusted root (in list): "trusted root CA provider", no private-key check.
 * - Issued by a trusted root: trusted via its issuer (e.g. a DigiCert intermediate).
 * - Issued by a cert in the pool that chains to a trusted root: trusted via chain.
 * - Self-signed but not in list: flagged as an unknown self-signed root.
 * - Otherwise: issued by an untrusted CA.
 *
 * @param pool - All decoded certs in the file; used to walk issuer chains.
 */
export function assessTrust(pem: string, isSelfSigned: boolean, pool: CertInfo[] = []): TrustStatus {
  return assessTrustInternal(pem, isSelfSigned, pool, new Set());
}

function assessTrustInternal(pem: string, isSelfSigned: boolean, pool: CertInfo[], seen: Set<string>): TrustStatus {
  const root = isTrustedRoot(pem);
  if (root.trusted) return root;
  if (isSelfSigned) return { trusted: false, reason: 'self-signed-but-unknown' };

  // Not a root itself: check whether its issuer is a trusted root.
  try {
    const cert = forge.pki.certificateFromPem(pem);
    const issuer = formatName(cert.issuer);
    if (BY_SUBJECT.has(issuer)) return { trusted: true, root: issuer, reason: 'issued-by-trusted-root' };

    // Walk the pool: is the issuer a cert in the pool that chains to a trusted root?
    // CertInfo.subject uses decoder.ts DN order (CN first); issuer uses trust.ts
    // order (C first). Normalize by re-formatting each pool cert's subject with
    // trust.ts's formatter before comparing.
    if (pool.length > 0) {
      const issuerCert = pool.find((c) => {
        try {
          return certSubject(c.pem) === issuer;
        } catch {
          return false;
        }
      });
      if (issuerCert && !seen.has(issuerCert.pem)) {
        seen.add(issuerCert.pem);
        const chainTrust = assessTrustInternal(issuerCert.pem, issuerCert.subject === issuerCert.issuer, pool, seen);
        if (chainTrust.trusted) {
          return { trusted: true, root: chainTrust.root, reason: 'issued-by-trusted-root-via-chain' };
        }
      }
    }
  } catch {
    /* unparseable: fall through */
  }
  return { trusted: false, reason: 'not-in-list' };
}