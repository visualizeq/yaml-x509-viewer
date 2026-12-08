import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isTrustedRoot, assessTrust } from '../src/trust.ts';
import { decodeCertificates } from '../src/decoder.ts';

const fx = (name: string) => readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'fixtures', name), 'utf8');

test('recognizes a trusted root CA from the bundled list', () => {
  // DigiCert Assured ID Root CA is in the system trust store / bundled list.
  const status = isTrustedRoot(fx('trusted-root.crt'));
  assert.equal(status.trusted, true);
  assert.ok(status.root?.includes('DigiCert'), `expected DigiCert root, got ${status.root}`);
});

test('flags an unknown self-signed root as not trusted', () => {
  // test root.crt is self-signed but not a known public CA.
  const status = assessTrust(fx('root.crt'), true);
  assert.equal(status.trusted, false);
  assert.equal(status.reason, 'self-signed-but-unknown');
});

test('intermediate certs are not flagged as trusted roots', () => {
  // intermediate.crt is signed by root.crt, not self-signed, not a root.
  const status = assessTrust(fx('intermediate.crt'), false);
  assert.equal(status.trusted, false);
  assert.equal(status.reason, 'not-in-list');
});

test('leaf certs are not flagged as trusted roots', () => {
  const status = assessTrust(fx('leaf.crt'), false);
  assert.equal(status.trusted, false);
  assert.equal(status.reason, 'not-in-list');
});
test('flags an intermediate issued by a trusted root as trusted via issuer', () => {
  // intermediate2.crt's issuer is "DigiCert Assured ID Root CA", a trusted root.
  const status = assessTrust(fx('intermediate2.crt'), false);
  assert.equal(status.trusted, true);
  assert.equal(status.reason, 'issued-by-trusted-root');
  assert.ok(status.root?.includes('DigiCert'), `expected DigiCert issuer, got ${status.root}`);
});

test('recognizes the user\'s DigiCert TLS RSA4096 Root G5 as trusted', () => {
  // The exact cert from the user's YAML: fingerprint 371a00dc...
  const status = isTrustedRoot(fx('DigiCertTLSRSA4096RootG5.crt'));
  assert.equal(status.trusted, true);
  assert.ok(status.root?.includes('DigiCert TLS RSA4096 Root G5'), `expected G5 root, got ${status.root}`);
});

test('cycle guard: mutually-issuing certs do not overflow the stack', () => {
  // cycle-a.crt and cycle-b.crt issue each other; neither is a trusted root.
  // assessTrust must terminate via the seen-set guard, not stack-overflow.
  const a = decodeCertificates(fx('cycle-a.crt'))[0];
  const b = decodeCertificates(fx('cycle-b.crt'))[0];
  const statusA = assessTrust(a.pem, a.subject === a.issuer, [a, b]);
  assert.equal(statusA.trusted, false);
  assert.equal(statusA.reason, 'not-in-list');
  const statusB = assessTrust(b.pem, b.subject === b.issuer, [a, b]);
  assert.equal(statusB.trusted, false);
  assert.equal(statusB.reason, 'not-in-list');
});