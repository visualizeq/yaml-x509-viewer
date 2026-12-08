// Trusted root CAs, sourced at runtime from Node's bundled Mozilla CA list
// (tls.rootCertificates). This keeps the list current with the Node version
// VS Code ships — no manual maintenance. Certs node-forge cannot parse
// (e.g. Ed25519 roots) are skipped.
//
// Matched by SHA-256 fingerprint first, then by subject DN as a fallback.
import tls from 'node:tls';
import forge from 'node-forge';

export interface TrustedRoot {
  subject: string;
  sha256: string;
}

function subjectOf(cert: forge.pki.Certificate): string {
  const parts: string[] = [];
  for (const key of ['C', 'O', 'OU', 'CN', 'ST', 'L']) {
    const field = cert.subject.getField(key);
    if (field && field.value) parts.push(`${key}=${field.value}`);
  }
  return parts.join(', ');
}

function buildTrustedRoots(): TrustedRoot[] {
  const roots: TrustedRoot[] = [];
  for (const pem of tls.rootCertificates) {
    let cert: forge.pki.Certificate;
    try {
      cert = forge.pki.certificateFromPem(pem);
    } catch {
      continue; // node-forge can't parse some roots (e.g. Ed25519); skip them.
    }
    const der = forge.util.decode64(
      pem.replace(/-----BEGIN CERTIFICATE-----/, '')
        .replace(/-----END CERTIFICATE-----/, '')
        .replace(/\s+/g, ''),
    );
    roots.push({
      subject: subjectOf(cert),
      sha256: forge.md.sha256.create().update(der).digest().toHex(),
    });
  }
  return roots;
}

export const trustedRoots: readonly TrustedRoot[] = buildTrustedRoots();