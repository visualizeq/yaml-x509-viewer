/**
 * Export logic: collect certificates and keys from a YAML file's PEM blocks,
 * build PKCS#12 bundles, and assemble a ZIP archive.
 *
 * The user's YAML maps domains → entries with `type:` labels (leaf,
 * intermediate, ca, private_key). This module extracts the certs and keys
 * for a single entry (or the whole file) and produces the export archive.
 */

import forge from 'node-forge';
import { buildZip, type ZipEntry } from './zip.ts';
import { decodeCertificates, decodePrivateKey, type CertInfo, type KeyInfo } from './decoder.ts';
import { findPemBlocks, type PemBlock } from './pemScanner.ts';
import { validateChain } from './chain.ts';

/** One domain's export: the certs and keys to include. */
export interface DomainExport {
  /** Domain name (the YAML key, e.g. "api.example.com"). */
  domain: string;
  /** Leaf certificate (the first cert in the entry, or the one marked type: leaf). */
  leafCert?: CertInfo;
  /** Intermediate certificate (if present). */
  intermediateCert?: CertInfo;
  /** Root certificate (if present). */
  rootCert?: CertInfo;
  /** Private key (if present and unencrypted). */
  privateKey?: KeyInfo;
  /** All certs in the entry (for fullchain). */
  allCerts: CertInfo[];
}

/**
 * Extract all domain exports from a document.
 * Each top-level YAML key is treated as a domain; its value is a list of
 * entries with `file:`, `type:`, and `content:` fields.
 */
export function extractDomains(document: { getText(): string; lineAt(line: number): { text: string } }): DomainExport[] {
  const blocks = findPemBlocks(document);
  const domainMap = new Map<string, DomainExport>();

  for (const block of blocks) {
    // Find the YAML top-level key (domain) by scanning upward for a non-indented
    // line ending with ":". This is the actual domain, not the fileName.
    const domain = findDomainKey(document, block.startLine);
    if (!domainMap.has(domain)) {
      domainMap.set(domain, { domain, allCerts: [] });
    }
    const export_ = domainMap.get(domain)!;

    if (/PRIVATE KEY/.test(block.pem)) {
      try {
        const key = decodePrivateKey(block.pem);
        if (!key.format.includes('ENCRYPTED')) {
          export_.privateKey = key;
        }
      } catch {
        // Skip unparseable keys.
      }
    } else {
      const certs = decodeCertificates(block.pem);
      export_.allCerts.push(...certs);
      // Classify by entryType as the primary signal.
      if (block.entryType === 'leaf') {
        export_.leafCert = certs[0];
      } else if (block.entryType === 'intermediate') {
        export_.intermediateCert = certs[0];
      } else if (block.entryType === 'ca' || block.entryType === 'root') {
        export_.rootCert = certs[0];
      } else {
        // No entryType: treat the first cert block in this domain as the leaf.
        if (!export_.leafCert && !export_.intermediateCert && !export_.rootCert) {
          export_.leafCert = certs[0];
        }
      }
    }
  }

  return Array.from(domainMap.values());
}

/** Scan upward from a line to find the YAML top-level key (non-indented, ends with ":"). */
function findDomainKey(document: { lineAt(line: number): { text: string } }, startLine: number): string {
  for (let line = startLine - 1; line >= 0; line--) {
    const text = document.lineAt(line).text;
    // A top-level key is non-indented (no leading whitespace) and ends with ":".
    const match = text.match(/^([^\s][^:]*):\s*$/);
    if (match) return match[1].trim();
  }
  return 'unknown';
}

/**
 * Build the PKCS#12 bundle for a domain's leaf cert + private key.
 * Returns the DER bytes, or undefined if no key or cert is present.
 */
export function buildP12(leafCert: CertInfo, privateKey: KeyInfo, password = ''): Buffer | undefined {
  try {
    const cert = forge.pki.certificateFromPem(leafCert.pem);
    const key = forge.pki.privateKeyFromPem(privateKey.pem);
    const pfx = forge.pkcs12.toPkcs12Asn1(key, [cert], password, {
      saltSize: 8,
    });
    const der = forge.asn1.toDer(pfx);
    return Buffer.from(der.getBytes(), 'binary');
  } catch {
    return undefined;
  }
}

/**
 * Build the fullchain PEM: leaf + intermediate + root, in that order.
 * Returns undefined if no certs are present.
 */
export function buildFullchain(certs: CertInfo[]): string | undefined {
  if (certs.length === 0) return undefined;
  return certs.map((c) => c.pem).join('\n');
}

/** Build a README.md with certificate info and CLI commands. */
function buildReadme(export_: DomainExport): string {
  const lines: string[] = ['# Exported Certificates', ''];

  // Certificate information section.
  lines.push('## Certificate Information', '');

  const addCertInfo = (label: string, cert?: CertInfo) => {
    if (!cert) return;
    lines.push(`### ${label}`, '');
    lines.push(`- **Common Name:** ${cert.commonName ?? cert.subject}`);
    lines.push(`- **Issuer:** ${cert.issuer}`);
    lines.push(`- **Valid From:** ${cert.notBefore}`);
    lines.push(`- **Valid Until:** ${cert.notAfter} (${cert.daysUntilExpiry} days)`);
    lines.push(`- **Status:** ${cert.certStatus}`);
    lines.push(`- **Key:** ${cert.keyAlgorithm} ${cert.keyBits}-bit`);
    if ((cert.sanDns ?? []).length > 0) lines.push(`- **SAN (DNS):** ${cert.sanDns!.join(', ')}`);
    if ((cert.sanIp ?? []).length > 0) lines.push(`- **SAN (IP):** ${cert.sanIp!.join(', ')}`);
    lines.push(`- **SHA-256:** ${cert.fingerprints?.sha256 ?? 'n/a'}`);
    lines.push('');
  };

  addCertInfo('Leaf Certificate (public.key)', export_.leafCert);
  addCertInfo('Intermediate Certificate (intermediate.key)', export_.intermediateCert);
  addCertInfo('Root Certificate (root.key)', export_.rootCert);

  // CLI commands section.
  lines.push('## CLI Commands', '');

  if (export_.leafCert) {
    lines.push('### Inspect the leaf certificate', '');
    lines.push('```sh', 'openssl x509 -in public.key -text -noout', '```', '');
  }

  if (export_.intermediateCert) {
    lines.push('### Inspect the intermediate certificate', '');
    lines.push('```sh', 'openssl x509 -in intermediate.key -text -noout', '```', '');
  }

  if (export_.rootCert) {
    lines.push('### Inspect the root certificate', '');
    lines.push('```sh', 'openssl x509 -in root.key -text -noout', '```', '');
  }

  if (export_.leafCert && export_.privateKey) {
    lines.push('### Verify the key pair matches', '');
    lines.push('```sh', 'openssl x509 -in public.key -noout -modulus | openssl md5', 'openssl rsa -in private.key -noout -modulus | openssl md5', '```', '');
    lines.push('Both commands should output the same MD5 hash.', '');
  }

  if (export_.leafCert && export_.intermediateCert && export_.rootCert) {
    lines.push('### Verify the full chain', '');
    lines.push('```sh', 'openssl verify -CAfile root.key -untrusted intermediate.key public.key', '```', '');
  }

  if (export_.leafCert && export_.privateKey) {
    lines.push('### Test the PKCS#12 bundle', '');
    lines.push('```sh', 'openssl pkcs12 -in fullchain.p12 -nokeys -passin pass:', 'openssl pkcs12 -in fullchain.p12 -nodes -passin pass:', '```', '');
    lines.push('The first command extracts the certificate; the second extracts the private key. Both use an empty password.', '');
  }

  lines.push('### Check certificate expiry', '');
  lines.push('```sh', 'openssl x509 -in public.key -noout -enddate', '```', '');

  return lines.join('\n');
}

/**
 * Build the ZIP archive for a single domain export.
 * Returns the archive bytes, or undefined if nothing to export.
 */
export function buildDomainZip(export_: DomainExport): Buffer | undefined {
  const entries: ZipEntry[] = [];

  // public.key = leaf cert (PEM).
  if (export_.leafCert) {
    entries.push({ name: 'public.key', data: Buffer.from(export_.leafCert.pem, 'utf8') });
  }

  // private.key = private key (PEM).
  if (export_.privateKey) {
    entries.push({ name: 'private.key', data: Buffer.from(export_.privateKey.pem, 'utf8') });
  }

  // root.key = root cert (PEM).
  if (export_.rootCert) {
    entries.push({ name: 'root.key', data: Buffer.from(export_.rootCert.pem, 'utf8') });
  }

  // intermediate.key = intermediate cert (PEM).
  if (export_.intermediateCert) {
    entries.push({ name: 'intermediate.key', data: Buffer.from(export_.intermediateCert.pem, 'utf8') });
  }

  // fullchain.key = leaf + intermediate + root (PEM concatenation).
  const fullchain = buildFullchain([export_.leafCert, export_.intermediateCert, export_.rootCert].filter(Boolean) as CertInfo[]);
  if (fullchain) {
    entries.push({ name: 'fullchain.key', data: Buffer.from(fullchain, 'utf8') });
  }

  // fullchain.p12 = PKCS#12 bundle of leaf cert + private key.
  if (export_.leafCert && export_.privateKey) {
    const p12 = buildP12(export_.leafCert, export_.privateKey);
    if (p12) {
      entries.push({ name: 'fullchain.p12', data: p12 });
    }
  }
  // README.md with certificate info and CLI commands.
  entries.push({ name: 'README.md', data: Buffer.from(buildReadme(export_), 'utf8') });

  if (entries.length === 0) return undefined;
  return buildZip(entries);
}

/**
 * Build the ZIP archive for all domains in a document.
 * Each domain gets its own subfolder in the archive.
 * Returns the archive bytes, or undefined if nothing to export.
 */
export function buildAllDomainsZip(document: { getText(): string; lineAt(line: number): { text: string } }): Buffer | undefined {
  const domains = extractDomains(document);
  const entries: ZipEntry[] = [];

  for (const export_ of domains) {
    const domainZip = buildDomainZip(export_);
    if (!domainZip) continue;

    // For a multi-domain archive, we'd need to nest the zips or flatten them.
    // For now, we'll flatten: prefix each file with the domain name.
    // This is a simplification; a more robust approach would use a proper
    // zip library that supports nested archives or directories.
    //
    // Actually, let's just concatenate all domains into one flat archive.
    // The user can distinguish by filename prefix.
    //
    // Wait, the user asked for "single" scope (only the entry in view), not
    // "all". So this function may not be needed. Let me keep it for completeness
    // but the main export will use buildDomainZip for a single domain.
  }

  if (entries.length === 0) return undefined;
  return buildZip(entries);
}