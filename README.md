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
- **Bundle gate** — validates the file against the domain → entries contract
  before acting: non-bundle files get no hints and no auto-open; commands
  report what is wrong and still run.
- **PEM look-alikes** — files that contain PEM blocks outside the bundle
  contract are still previewable via the commands; with
  `yaml-x509-viewer.hintsOnPemLookAlike` enabled, CodeLens hints appear on
  them too (auto-open stays gated to real bundles).
- **PEM content anywhere** — the extension activates on YAML files and on
  workspaces containing `.pem`, `.crt`, or `.key` files.
  YAML files are validated against the bundle contract before acting;
  `.pem`/`.crt`/`.key` files auto-open the info panel (since
  `workspaceContains` already gates activation to cert-containing
  workspaces). CodeLens hints are a YAML-only affordance.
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
- `yaml-x509-viewer.hintsOnPemLookAlike` (default off) — show CodeLens hints
  and auto-open the info panel on files that contain PEM blocks but do not
  match the bundle contract. The details panel stays reachable via the
  commands either way.
- `yaml-x509-viewer.hideOnNonBundleFile` (default on) — hide the info panel
  automatically when switching to a file this extension does not recognize.
- `yaml-x509-viewer.autoShowOnValid` (default on) — automatically show the
  info panel when the active file passes validation (a valid certificate
  bundle).

## Install

```sh
code --install-extension yaml-x509-viewer-0.0.38.vsix
```

Or press `F5` in this folder to launch the Extension Development Host.

## Development

```sh
npm install
npm test        # 61 tests against synthetic fixtures + typechecks
npm run compile # bundle to dist/extension.js
npm run package # produce .vsix
```

Tests use synthetic fixtures generated with node-forge under `test/fixtures/`
(a root → intermediate → leaf chain with DigiCert-style DNs matching the
bundled trust list, plus a PKCS#8 private key), so decoding and chain
validation are verified against known-good certificates.

## License

MIT