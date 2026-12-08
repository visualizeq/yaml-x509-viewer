import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { decodeCertificates, decodePrivateKey, checkKeyPair } from '../src/decoder.ts';
import { validateChain } from '../src/chain.ts';

const fx = (name: string) => readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'fixtures', name), 'utf8');

test('decodes a leaf certificate with SANs', () => {
  const certs = decodeCertificates(fx('leaf.crt'));
  assert.equal(certs.length, 1);
  const c = certs[0];
  assert.equal(c.commonName, 'api-test.example.com');
  assert.equal(c.subjectOrg, 'Test Leaf Org');
  assert.ok(c.sanDns.includes('api-test.example.com'));
  assert.ok(c.sanDns.includes('www.example.com'));
  assert.equal(c.keyAlgorithm, 'RSA');
  assert.equal(c.keyBits, 2048);
  assert.equal(c.isCA, false);
  assert.equal(c.expired, false);
  assert.match(c.fingerprints.sha256, /^[0-9a-f]{64}$/);
  assert.match(c.fingerprints.sha1, /^[0-9a-f]{40}$/);
});

test('flags a not-yet-valid certificate distinctly from expired', () => {
  const c = decodeCertificates(fx('future.crt'))[0];
  assert.equal(c.commonName, 'future.example.com');
  assert.equal(c.certStatus, 'notYetValid');
  assert.equal(c.expired, false, 'not-yet-valid must not be reported as expired');
  assert.ok(c.daysUntilExpiry > 0);
  // sanity: the currently-valid leaf is 'valid', not 'notYetValid'
  assert.equal(decodeCertificates(fx('leaf.crt'))[0].certStatus, 'valid');
});

test('decodes CA certificates and flags isCA', () => {
  const root = decodeCertificates(fx('root.crt'))[0];
  assert.equal(root.commonName, 'Test Root CA');
  assert.equal(root.isCA, true);
  assert.equal(root.subject, root.issuer, 'root must be self-signed');

  const inter = decodeCertificates(fx('intermediate.crt'))[0];
  assert.equal(inter.commonName, 'Test Intermediate CA');
  assert.equal(inter.isCA, true);
  assert.notEqual(inter.subject, inter.issuer, 'intermediate must NOT be self-signed');
});

test('decodes all certs in a concatenated fullchain', () => {
  const certs = decodeCertificates(fx('fullchain.crt'));
  assert.equal(certs.length, 3);
  assert.equal(certs[0].commonName, 'api-test.example.com');
  assert.equal(certs[1].commonName, 'Test Intermediate CA');
  assert.equal(certs[2].commonName, 'Test Root CA');
});

test('decodes a PKCS#8 private key', () => {
  const key = decodePrivateKey(fx('private.key'));
  assert.equal(key.algorithm, 'RSA');
  assert.equal(key.bits, 2048);
  assert.match(key.publicKeyFingerprint, /^[0-9a-f]{64}$/);
});

test('validates the full chain leaf -> intermediate -> root', () => {
  const certs = decodeCertificates(fx('fullchain.crt'));
  const result = validateChain(certs);
  assert.equal(result.complete, true, `issues: ${result.issues.join('; ')}`);
  assert.equal(result.links.length, 3);
  // leaf is signed by the intermediate, which is found in the pool
  assert.equal(result.links[0].issuerCert?.commonName, 'Test Intermediate CA');
  assert.equal(result.links[0].signatureValid, true);
  assert.equal(result.links[2].isRoot, true);
});

test('detects a broken chain (leaf signed by unrelated cert)', () => {
  const leaf = decodeCertificates(fx('leaf.crt'))[0];
  const root = decodeCertificates(fx('root.crt'))[0];
  const result = validateChain([leaf, root]);
  assert.equal(result.complete, false);
  // leaf's issuer (Test Intermediate CA) is not in the pool
  assert.ok(result.issues.some((i) => i.includes('not present in this file')));
  assert.equal(result.links[1].isRoot, true, 'root is self-signed');
});

test('resolves a standalone leaf when its issuer is elsewhere in the file', () => {
  // The user's case: a standalone leaf block whose issuer (intermediate)
  // lives in a different block of the same file.
  const leaf = decodeCertificates(fx('leaf.crt'))[0];
  const inter = decodeCertificates(fx('intermediate.crt'))[0];
  const result = validateChain([leaf], [leaf, inter]);
  assert.equal(result.complete, true, `issues: ${result.issues.join('; ')}`);
  assert.equal(result.links[0].issuerCert?.commonName, 'Test Intermediate CA');
  assert.equal(result.links[0].signatureValid, true);
});

test('confirms a matching keypair by modulus', () => {
  // private.key is the PKCS#8 form of the leaf cert's key.
  assert.equal(checkKeyPair(fx('leaf.crt'), fx('private.key')), 'match');
});

test('detects a mismatched keypair by modulus', () => {
  assert.equal(checkKeyPair(fx('leaf.crt'), fx('other-private.key')), 'mismatch');
});

test('exposes modulusHex on decoded certs and keys', () => {
  const cert = decodeCertificates(fx('leaf.crt'))[0];
  const key = decodePrivateKey(fx('private.key'));
  assert.ok(cert.modulusHex && cert.modulusHex.length > 0);
  assert.equal(key.modulusHex, cert.modulusHex);
});

test('skips malformed PEM blocks without throwing', () => {
  const certs = decodeCertificates('-----BEGIN CERTIFICATE-----\nnotbase64!!\n-----END CERTIFICATE-----\n' + fx('leaf.crt'));
  assert.equal(certs.length, 1);
});