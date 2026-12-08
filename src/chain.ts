import forge from 'node-forge';
import type { CertInfo } from './decoder';

export interface ChainLink {
  cert: CertInfo;
  /** The cert that issued this one, found anywhere in scope (null if none). */
  issuerCert: CertInfo | null;
  /** True if the issuer/subject match succeeded AND the signature verifies. */
  signatureValid: boolean;
  /** True if this cert is a self-signed root. */
  isRoot: boolean;
}

export interface ChainResult {
  links: ChainLink[];
  complete: boolean;
  /** Human-readable issues, empty when the chain is sound. */
  issues: string[];
}

/**
 * Validate certificates against a pool of all certs in scope. Each cert is
 * checked: if self-signed → root; else find its issuer anywhere in the pool
 * and verify the signature. This resolves standalone leaf/intermediate blocks
 * correctly when the signing cert lives in another block of the same file.
 */
export function validateChain(certs: CertInfo[], pool: CertInfo[] = certs): ChainResult {
  const issues: string[] = [];
  if (certs.length === 0) return { links: [], complete: false, issues };

  const links: ChainLink[] = certs.map((cert) => {
    // Self-signed → root, nothing to verify against.
    if (cert.subject === cert.issuer) {
      return { cert, issuerCert: null, signatureValid: true, isRoot: true };
    }
    // Find the issuer anywhere in the pool (prefer the cert's own block list).
    const issuerCert = pool.find((c) => c !== cert && c.subject === cert.issuer) ?? null;
    if (!issuerCert) {
      issues.push(`"${cert.commonName ?? cert.subject}" is issued by "${cert.issuer}", which is not present in this file`);
      return { cert, issuerCert: null, signatureValid: false, isRoot: false };
    }
    const signatureValid = verifySignature(cert, issuerCert);
    if (!signatureValid) {
      issues.push(`signature of "${cert.commonName ?? cert.subject}" does not verify against its issuer "${issuerCert.commonName ?? issuerCert.subject}"`);
    }
    return { cert, issuerCert, signatureValid, isRoot: false };
  });

  // A chain is complete when every non-root cert has a verified issuer.
  const complete = links.every((l) => l.isRoot || (l.signatureValid && l.issuerCert !== null));

  return { links, complete, issues };
}

function verifySignature(cert: CertInfo, issuer: CertInfo): boolean {
  try {
    // forge: issuer.verify(child) verifies child's signature against issuer's key.
    const c = forge.pki.certificateFromPem(cert.pem);
    const i = forge.pki.certificateFromPem(issuer.pem);
    return i.verify(c);
  } catch {
    return false;
  }
}