import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { findPemBlocks } from '../src/pemScanner.ts';
import { decodeCertificates, checkKeyPair } from '../src/decoder.ts';
import { validateChain } from '../src/chain.ts';
import { assessTrust } from '../src/trust.ts';

const fx = (name: string) => readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'fixtures', name), 'utf8');

// Synthetic chain with DigiCert-style DNs matching trustList entries.
// Reconstruct the YAML shape and run the full pipeline (scan → decode →
// chain-with-pool → trust) end to end.
function buildUserYaml(): string {
  const entry = (file: string, type: string, pem: string) =>
    [`  - file: ${file}`, `    type: ${type}`, '    content: |', ...pem.trim().split('\n').map((l) => `      ${l}`)].join('\n');
  return [
    'api.example.com:',
    entry('root.key', 'ca', fx('synthetic-root.crt')),
    '',
    entry('intermediate.key', 'intermediate', fx('synthetic-intermediate.crt')),
    '',
    entry('public.key', 'leaf', fx('synthetic-leaf.crt')),
    '',
    entry('private.key', 'private_key', fx('synthetic-leaf.key')),
    '',
  ].join('\n');
}

test('user scenario: every block chains cleanly against the full file pool', () => {
  const yaml = buildUserYaml();
  const lines = yaml.split('\n');
  const doc = { getText: () => yaml, lineAt: (l: number) => ({ text: lines[l] ?? '' }) };
  const blocks = findPemBlocks(doc);
  assert.equal(blocks.length, 4, 'expected root, intermediate, leaf, and private_key blocks');

  const allCerts = blocks.flatMap((b) => (b.kind === 'certificate' ? decodeCertificates(b.pem) : []));
  assert.equal(allCerts.length, 3);

  for (const b of blocks) {
    if (b.kind !== 'certificate') continue;
    const certs = decodeCertificates(b.pem);
    const chain = validateChain(certs, allCerts);
    assert.equal(chain.complete, true, `${b.fileName}: ${chain.issues.join('; ')}`);
  }
});

test('user scenario: trust labels are correct for each cert', () => {
  const root = decodeCertificates(fx('synthetic-root.crt'))[0];
  const intermediate = decodeCertificates(fx('synthetic-intermediate.crt'))[0];
  const leaf = decodeCertificates(fx('synthetic-leaf.crt'))[0];

  // Root is self-signed and in the trust list.
  const rootTrust = assessTrust(root.pem, root.subject === root.issuer);
  assert.equal(rootTrust.trusted, true);
  assert.ok(rootTrust.root?.includes('DigiCert TLS RSA4096 Root G5'));

  // Intermediate is issued by the trusted G5 root.
  const interTrust = assessTrust(intermediate.pem, intermediate.subject === intermediate.issuer);
  assert.equal(interTrust.trusted, true);

  // Leaf is issued by the synthetic intermediate, which chains to the trusted
  // G5 root in the pool, so it is trusted via chain-walk.
  const leafTrust = assessTrust(leaf.pem, leaf.subject === leaf.issuer, [root, intermediate, leaf]);
  assert.equal(leafTrust.trusted, true);
  assert.equal(leafTrust.reason, 'issued-by-trusted-root-via-chain');
});

test('user scenario: leaf chain resolves via the intermediate in the file', () => {
  const leaf = decodeCertificates(fx('synthetic-leaf.crt'))[0];
  const intermediate = decodeCertificates(fx('synthetic-intermediate.crt'))[0];
  const result = validateChain([leaf], [leaf, intermediate]);
  assert.equal(result.complete, true, `issues: ${result.issues.join('; ')}`);
  assert.equal(result.links[0].issuerCert?.commonName, 'DigiCert G5 TLS RSA4096 SHA384 2021 CA1');
  assert.equal(result.links[0].signatureValid, true);
});

test('user scenario: leaf keypair matches by modulus', () => {
  assert.equal(checkKeyPair(fx('synthetic-leaf.crt'), fx('synthetic-leaf.key')), 'match');
});