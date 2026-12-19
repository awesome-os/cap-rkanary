import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import {
  buildScanCommand,
  DEFAULT_ROOT_DIR,
  getNativeSources,
  loadCweLedger,
  loadGrammarPins,
  loadRuleCatalog,
  parseDcfRules,
  RKANARY_CAPABILITY_ID,
  RKANARY_LICENSE,
  RKANARY_RULE_FILES,
  RKANARY_TREE_SITTER_LANGUAGES,
  summarizeCatalog,
} from '../cap/index.mts';
import { capabilityManifest, createRkanaryCapability } from '../cap/capability.mts';

test('capabilityManifest exposes accurate Awesome-OS identity and GPL-3.0-or-later license', () => {
  assert.equal(capabilityManifest.id, RKANARY_CAPABILITY_ID);
  assert.equal(capabilityManifest.license, RKANARY_LICENSE);
  assert.equal(capabilityManifest.isolation, 'native-abi');
  assert.deepEqual(capabilityManifest.kinds, ['forensics', 'security', 'sast']);
  assert.ok(capabilityManifest.provides.includes('rkanary.rules'));
  assert.ok(capabilityManifest.provides.includes('rkanary.cwe'));
});

test('parseDcfRules parses multi-line DCF rule blocks accurately', () => {
  const sample = `# comment line
Id: RC9999
Slug: sample-rule
CWE: CWE-78, CWE-88
Title: Sample Command Injection
Level: error
Precision: high
Languages: r, python
Engine: taint
Description: line one
 line two
`;
  const parsed = parseDcfRules(sample, 'sample.dcf');
  assert.equal(parsed.length, 1);
  assert.equal(parsed[0].id, 'RC9999');
  assert.deepEqual(parsed[0].cwes, ['CWE-78', 'CWE-88']);
  assert.deepEqual(parsed[0].languages, ['r', 'python']);
  assert.equal(parsed[0].description, 'line one line two');
  assert.equal(parsed[0].sourceFile, 'sample.dcf');
});

test('loadRuleCatalog loads all 768 rules across 11 DCF packs', () => {
  const rules = loadRuleCatalog();
  assert.equal(rules.length, 768);
  const files = new Set(rules.map((r) => r.sourceFile));
  for (const expected of RKANARY_RULE_FILES) {
    assert.ok(files.has(expected), `missing rule file ${expected}`);
  }
});

test('loadCweLedger loads all 956 MITRE CWE research view entries', () => {
  const cwes = loadCweLedger();
  assert.equal(cwes.length, 956);
  assert.ok(cwes.every((entry) => entry.cwe.startsWith('CWE-')));
});

test('loadGrammarPins loads tree-sitter runtime and all 14 grammars', () => {
  const pins = loadGrammarPins();
  assert.equal(pins.length, 15);
  assert.equal(pins[0].name, 'tree-sitter');
  for (const lang of RKANARY_TREE_SITTER_LANGUAGES) {
    assert.ok(
      pins.some((p) => p.name === lang),
      `missing grammar pin for ${lang}`,
    );
  }
});

test('summarizeCatalog aggregates counts consistently', () => {
  const summary = summarizeCatalog();
  assert.equal(summary.totalRules, 768);
  assert.equal(summary.totalCwes, 956);
  assert.equal(summary.grammarPinCount, 15);
  const fileSum = Object.values(summary.byFile).reduce((a, b) => a + b, 0);
  assert.equal(fileSum, 768);
  const levelSum = Object.values(summary.byLevel).reduce((a, b) => a + b, 0);
  assert.equal(levelSum, 768);
});

test('buildScanCommand produces safe Rscript argv arrays', () => {
  const argv = buildScanCommand({
    targetPath: 'src',
    format: 'sarif',
    outputPath: 'out.sarif',
    minLevel: 'error',
    quality: true,
    include: ['RC4001'],
    exclude: ['RC9001'],
  });
  assert.deepEqual(argv, [
    'Rscript',
    '-e',
    'rkanary::rkanary_main()',
    'scan',
    'src',
    '--format',
    'sarif',
    '--output',
    'out.sarif',
    '--min-level',
    'error',
    '--quality',
    '--include',
    'RC4001',
    '--exclude',
    'RC9001',
  ]);
  assert.throws(() => buildScanCommand({ targetPath: '   ' }));
});

test('getNativeSources lists existing C sources and include directories', () => {
  const native = getNativeSources();
  assert.equal(native.includeDirs.length, 2);
  for (const dir of native.includeDirs) {
    assert.ok(existsSync(join(DEFAULT_ROOT_DIR, dir)), `missing include dir ${dir}`);
  }
  assert.ok(native.cSources.length >= 25);
  for (const src of native.cSources) {
    assert.ok(existsSync(join(DEFAULT_ROOT_DIR, src)), `missing C source ${src}`);
  }
});

test('createRkanaryCapability finds rules by CWE id with or without prefix', () => {
  const cap = createRkanaryCapability();
  const withPrefix = cap.findRulesByCwe('CWE-78');
  const withoutPrefix = cap.findRulesByCwe('78');
  assert.ok(withPrefix.length > 0);
  assert.deepEqual(withPrefix, withoutPrefix);
  assert.equal(cap.getSupportedLanguages().treeSitter.length, 14);
  assert.equal(cap.getSupportedLanguages().lexer.length, 24);
});
