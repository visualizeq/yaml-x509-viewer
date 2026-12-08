# YAML X.509 Viewer

Decode X.509 certificates embedded in YAML files.

For files shaped like:

```yaml
api.example.com:
  - file: leaf.key
    type: leaf
    content: |
      -----BEGIN CERTIFICATE-----
      ...
      -----END CERTIFICATE-----
```

## Features

- **Inline hints** — a CodeLens above every certificate/key block showing
  `CN · key · expiry`, color-coded (✅ valid / ⚠️ expiring / ⛔ expired / 🔑 key).
  Click it to open full details.
- **Details panel** — subject, issuer, serial, validity + days remaining,
  key algorithm/size, SANs, CA flag, SHA-256 & SHA-1 fingerprints, and the
  raw PEM.
- **Chain validation** — checks that each certificate is signed by the next
  and the chain terminates at a self-signed root; reports issues when broken.
- **Private keys** — decoded as key metadata (algorithm, bits, public-key
  fingerprint) rather than failing.
- **Quick pick** — `YAML X.509: View Certificates in This File` lists every
  block in the active file.

## Commands

| Command | What it does |
|---|---|
| `YAML X.509: View Certificates in This File` | Quick-pick all cert/key blocks in the active file |
| `YAML X.509: Show Certificate Details` | Open the details panel for a block (also triggered by CodeLens clicks) |

## Settings

- `yaml-x509-viewer.warnExpiryDays` (default 30) — days-before-expiry that
  turns a hint amber.

## Install

```sh
code --install-extension yaml-x509-viewer-0.0.38.vsix
```

Or press `F5` in this folder to launch the Extension Development Host.

## Development

```sh
npm install
npm test        # 28 tests against synthetic fixtures + typechecks
npm run compile # bundle to dist/extension.js
npm run package # produce .vsix
```

Tests use synthetic fixtures generated with node-forge under `test/fixtures/`
(a root → intermediate → leaf chain with DigiCert-style DNs matching the
bundled trust list, plus a PKCS#8 private key), so decoding and chain
validation are verified against known-good certificates.

## License

MIT