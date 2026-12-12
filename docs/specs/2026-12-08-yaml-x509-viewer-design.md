# yaml-x509-viewer — design

## Intent

A VS Code extension that decodes X.509 certificates embedded in YAML config
files (domain → list of `{file, type, content}` entries with PEM blocks) and
shows their details in two surfaces: inline hints while editing, and a full
details panel on demand.

## Goals

- Decode every PEM certificate block in a YAML file: subject, issuer, serial,
  validity, key algorithm/size, SANs, CA flag, SHA-256/SHA-1 fingerprints.
- Decode private key blocks (type, bits, public-key fingerprint) instead of
  erroring on them.
- Validate chains: leaf → intermediate → root via signature verification,
  using the `type` field labels.
- Inline CodeLens hints per block, color-coded by expiry status.
- No reliance on system openssl; pure JS (node-forge).

## Non-goals

- Live TLS handshake inspection, OCSP/CRL online checks.
- Editing or rewriting the YAML.
- Non-YAML file types.

## Approaches considered

1. **Dependency-free ASN.1 decoder** — rejected: X.509 parsing is subtle
   (generalized time, extensions, multi-RDN names); node-forge is pure JS and
   battle-tested.
2. **Regex-only YAML scanning** — rejected as the primary parser: nested maps
   and multi-document files break naive regex; kept regex only for PEM block
   extraction inside already-parsed text.
3. **Chosen:** node-forge for decoding, line-based PEM scanning with upward
   lookup for `file:`/`type:` metadata (robust to arbitrary nesting),
   CodeLens + webview panels for the two surfaces.

## How it works

- `src/pemScanner.ts` — scans document text for PEM blocks, maps each to a
  line range, and looks upward ≤12 lines for the entry's `file:`/`type:`.
- `src/decoder.ts` — decodes certificates and keys via node-forge.
- `src/chain.ts` — signature-based chain validation (issuer/subject match +
  `verify`), reports issues.
- `src/lens.ts` — CodeLens provider + details panel opener.
- `src/detailsView.ts` — webview HTML rendering.
- `src/extension.ts` — activation, commands, quick-pick.

## Amendment (2026-12-12): structural validation gate

Amends approach 2 above: the plugin now validates each document against the
bundle contract before any surface acts. `src/validator.ts` parses with the
`yaml` package (structure: top-level domain mapping → list of entries →
`file`/`type`/`content` string scalars; `type` ∈ ca/intermediate/private_key/
leaf/fullchain; non-empty `content` must contain a PEM marker). Gating:
CodeLens and auto-open are silent for non-bundle files; explicit commands
report the issues and still run. Regex PEM extraction (`pemScanner`) is kept
as the inner scanner — the spec's original intent.

## Verification

- 9 tests (`npm test`) against openssl-generated fixtures
  (root/intermediate/leaf/fullchain + PKCS#8 key), including broken-chain and
  malformed-PEM cases.
- `tsc --noEmit` clean for src and tests.
- esbuild bundle loads with `activate`/`deactivate` exports.
- `vsce package` produces a .vsix.

## Left to the user

- Install: `code --install-extension yaml-x509-viewer-0.0.38.vsix` or press F5
  in this folder to run the Extension Development Host.