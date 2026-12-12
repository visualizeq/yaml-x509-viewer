import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { validateBundle, summarizeIssues } from "../src/validator.ts";
import { findPemBlocks } from "../src/pemScanner.ts";

// --- The canonical valid shape from the README contract -------------------

const VALID = `api.example.com:
  - file: leaf.key
    type: leaf
    content: |
      -----BEGIN CERTIFICATE-----
      AAAA
      -----END CERTIFICATE-----
`;

test("valid bundle passes", () => {
  const result = validateBundle(VALID);
  assert.equal(result.ok, true);
  assert.deepEqual(result.issues, []);
});

test("every declared entry type is accepted", () => {
  for (const type of ["ca", "intermediate", "private_key", "leaf", "fullchain"]) {
    const text = `api.example.com:\n  - file: f.key\n    type: ${type}\n    content: |\n      -----BEGIN CERTIFICATE-----\n      -----END CERTIFICATE-----\n`;
    assert.equal(validateBundle(text).ok, true, `type ${type} should pass`);
  }
});

// --- Strictness: structural + type enum + PEM content ----------------------

test("syntax errors are reported with position", () => {
  const result = validateBundle("api.example.com: [unclosed\n");
  assert.equal(result.ok, false);
  assert.ok(result.issues.some((i) => i.message.startsWith("YAML syntax error")));
});

test("empty and comment-only documents are invalid", () => {
  assert.equal(validateBundle("").ok, false);
  assert.equal(validateBundle("# just a comment\n").ok, false);
});

test("non-mapping top level is invalid", () => {
  const result = validateBundle("- one\n- two\n");
  assert.equal(result.ok, false);
  assert.ok(result.issues.some((i) => i.message.includes("top level must be a mapping")));
});

test("domain value must be a list", () => {
  const result = validateBundle("api.example.com: leaf.key\n");
  assert.equal(result.ok, false);
  assert.ok(result.issues.some((i) => i.message.includes("value must be a list")));
});

test("entry list must not be empty", () => {
  const result = validateBundle("api.example.com: []\n");
  assert.equal(result.ok, false);
  assert.ok(result.issues.some((i) => i.message.includes("entry list is empty")));
});

test("entry missing a required key is invalid", () => {
  const result = validateBundle("api.example.com:\n  - file: f.key\n    type: leaf\n");
  assert.equal(result.ok, false);
  assert.ok(result.issues.some((i) => i.message.includes("missing 'content'")));
});

test("non-scalar entry value is invalid", () => {
  const result = validateBundle("api.example.com:\n  - file:\n      nested: true\n    type: leaf\n    content: x\n");
  assert.equal(result.ok, false);
  assert.ok(result.issues.some((i) => i.message.includes("must be a scalar value")));
});

test("unknown entry type is invalid, with a defined line", () => {
  const text = "api.example.com:\n  - file: f.key\n    type: server\n    content: x\n";
  const result = validateBundle(text);
  assert.equal(result.ok, false);
  const issue = result.issues.find((i) => i.message.includes("type must be one of"));
  assert.ok(issue, "type issue missing");
  assert.ok(issue.line !== undefined && issue.line > 0, "type issue must carry a line");
});

test("non-PEM content is invalid", () => {
  const result = validateBundle("api.example.com:\n  - file: f.key\n    type: leaf\n    content: hello world\n");
  assert.equal(result.ok, false);
  assert.ok(result.issues.some((i) => i.message.includes("contains no PEM block")));
});

test("private key marker content is accepted", () => {
  const text = "api.example.com:\n  - file: f.key\n    type: private_key\n    content: |\n      -----BEGIN PRIVATE KEY-----\n      AAA\n      -----END PRIVATE KEY-----\n";
  const result = validateBundle(text);
  assert.equal(result.ok, true, result.issues.map((i) => i.message).join("; "));
});

test("fullchain with multiple certificate blocks is accepted", () => {
  const text = "api.example.com:\n  - file: f.key\n    type: fullchain\n    content: |\n" + "      -----BEGIN CERTIFICATE-----\n      a\n      -----END CERTIFICATE-----\n" + "      -----BEGIN CERTIFICATE-----\n      b\n      -----END CERTIFICATE-----\n";
  assert.equal(validateBundle(text).ok, true);
});

test("empty content is allowed (contract tolerates blank content)", () => {
  const result = validateBundle('api.example.com:\n  - file: f.key\n    type: leaf\n    content: ""\n');
  assert.equal(result.ok, true, result.issues.map((i) => i.message).join("; "));
});

// --- Position sanity --------------------------------------------------------

test("issues carry 1-based positions pointing at the offending line", () => {
  const text = "api.example.com:\n  - file: f.key\n    type: nope\n    content: x\n";
  const result = validateBundle(text);
  assert.equal(result.ok, false);
  const issue = result.issues.find((i) => i.message.includes("type must be one of"));
  assert.ok(issue);
  assert.equal(issue.line, 3, "issue line should be the type: line");
});

// --- Valid YAML that is not a bundle -----------------------------------------

test("valid simple YAML files that do not match the bundle structure are rejected", () => {
  const nonBundles = [
    { name: "flat key/value config", text: "name: ci\nversion: 1\nenabled: true\n" },
    { name: "nested map (compose-style)", text: "services:\n  web:\n    image: nginx\n    ports: []\n" },
    { name: "top-level list", text: "- one\n- two\n" },
    { name: "scalar document", text: "just a string\n" },
  ];
  for (const { name, text } of nonBundles) {
    const result = validateBundle(text);
    assert.equal(result.ok, false, `${name}: gate must reject`);
    assert.ok(result.issues.length > 0, `${name}: expected at least one issue`);
    for (const issue of result.issues) {
      assert.ok(issue.line !== undefined, `${name}: issue must carry a line: ${issue.message}`);
    }
  }
});

test("flat key/value YAML reports the list-shaped-value violation", () => {
  const result = validateBundle("name: ci\nversion: 1\n");
  assert.equal(result.ok, false);
  assert.ok(
    result.issues.some((i) => i.message.includes("value must be a list")),
    "scalar domain values should be reported as needing a list",
  );
});

// --- Harmlessness: valid non-bundle files are left untouched -------------------

test("innocent-config.yaml: valid YAML that the extension leaves untouched", () => {
  const text = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "fixtures", "innocent-config.yaml"), "utf8");
  // 1. The gate rejects it, so CodeLens/auto-open stay silent.
  const result = validateBundle(text);
  assert.equal(result.ok, false, "innocent config must not pass the bundle gate");
  assert.ok(result.issues.length > 0, "expected issues explaining why");
  for (const issue of result.issues) {
    assert.ok(issue.line !== undefined, `issue must carry a line: ${issue.message}`);
  }
  // 2. Read-path over it is harmless: no PEM blocks, nothing decodes, no throw.
  const lines = text.split("\n");
  const doc = { getText: () => text, lineAt: (l: number) => ({ text: lines[l] ?? "" }) };
  assert.deepEqual(findPemBlocks(doc), [], "innocent config must yield zero PEM blocks");
});

test("raw-pem.txt: arbitrary file with PEM blocks is still scannable", () => {
  const text = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "fixtures", "raw-pem.txt"), "utf8");
  // Not YAML at all, so the bundle gate rejects it, ...
  const result = validateBundle(text);
  assert.equal(result.ok, false);
  // ... but the PEM blocks are found and typed, so the explicit commands
  // and the info panel can render them.
  const lines = text.split("\n");
  const doc = { getText: () => text, lineAt: (l: number) => ({ text: lines[l] ?? "" }) };
  const blocks = findPemBlocks(doc);
  assert.equal(blocks.length, 2, "one certificate and one private key block");
  assert.equal(blocks[0].kind, "certificate");
  assert.equal(blocks[1].kind, "private_key");
  assert.ok(blocks[0].startLine < blocks[1].startLine, "blocks must be ordered by position");
});

test("pem-look.yaml: PEM outside the bundle contract is still scannable", () => {
  const text = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "fixtures", "pem-look.yaml"), "utf8");
  // Fails the gate (values are not entry lists), ...
  const result = validateBundle(text);
  assert.equal(result.ok, false);
  // ... but the PEM blocks are still found and decodable, so the explicit
  // commands can preview them.
  const lines = text.split("\n");
  const doc = { getText: () => text, lineAt: (l: number) => ({ text: lines[l] ?? "" }) };
  const blocks = findPemBlocks(doc);
  assert.equal(blocks.length, 2, "one certificate and one private key block");
  assert.equal(blocks[0].kind, "certificate");
  assert.equal(blocks[1].kind, "private_key");
  assert.ok(blocks[0].startLine < blocks[1].startLine, "blocks must be ordered by position");
});

// --- Fixture files -----------------------------------------------------------

test("sample-bundle.yaml fixture is valid", () => {
  const text = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "fixtures", "sample-bundle.yaml"), "utf8");
  const result = validateBundle(text);
  assert.equal(result.ok, true, result.issues.map((i) => i.message).join("; "));
});

test("syntax-error-bundle.yaml fixture reports YAML syntax errors", () => {
  const text = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "fixtures", "syntax-error-bundle.yaml"), "utf8");
  const result = validateBundle(text);
  assert.equal(result.ok, false);
  const syntax = result.issues.filter((i) => i.message.startsWith("YAML syntax error"));
  assert.ok(syntax.length >= 5, `expected >=5 syntax issues, got ${syntax.length}`);
  for (const issue of syntax) {
    assert.ok(issue.line !== undefined && issue.col !== undefined, `syntax issue must carry a position: ${issue.message}`);
  }
});

test("invalid-bundle.yaml fixture fails with one issue per violation class", () => {
  const text = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "fixtures", "invalid-bundle.yaml"), "utf8");
  const result = validateBundle(text);
  assert.equal(result.ok, false);
  const messages = result.issues.map((i) => i.message);
  assert.ok(
    messages.some((m) => m.includes("missing 'type'")),
    "missing type",
  );
  assert.ok(
    messages.some((m) => m.includes("type must be one of")),
    "wrong type",
  );
  assert.ok(
    messages.some((m) => m.includes("contains no PEM block")),
    "non-PEM content",
  );
  assert.ok(
    messages.some((m) => m.includes("value must be a list")),
    "scalar domain value",
  );
  assert.ok(
    messages.some((m) => m.includes("missing 'content'")),
    "missing content",
  );
  for (const issue of result.issues) {
    assert.ok(issue.line !== undefined, `issue must carry a line: ${issue.message}`);
  }
});

// --- summarizeIssues --------------------------------------------------------

test("summarizeIssues truncates with a remainder count", () => {
  const issues = Array.from({ length: 5 }, (_, n) => ({ message: `issue ${n}` }));
  assert.equal(summarizeIssues(issues, 2), "issue 0; issue 1 (+3 more)");
});
