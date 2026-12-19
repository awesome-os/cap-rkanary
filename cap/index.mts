/**
 * @file cap/index.mts
 * @description Zero-dependency TypeScript wrapper for rkanary — semantic code
 * analysis, taint tracking, CWE-mapped rule catalog (768 rules across 11 DCF
 * packs), vendored tree-sitter runtime/grammars (14 languages), and safe
 * Rscript CLI command construction.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const RKANARY_CAPABILITY_ID = 'io.github.awesome-os.cap-rkanary';
export const RKANARY_PACKAGE_NAME = '@awesome-os/cap-rkanary';
export const RKANARY_UPSTREAM_REPO = 'https://github.com/rootcoder007/rkanary';
export const RKANARY_LICENSE = 'GPL-3.0-or-later';
export const RKANARY_EDITION = 'edition-forensic-lab';

export const RKANARY_TREE_SITTER_LANGUAGES = [
  'r',
  'python',
  'c',
  'cpp',
  'javascript',
  'typescript',
  'java',
  'php',
  'go',
  'bash',
  'rust',
  'html',
  'dockerfile',
  'yaml',
] as const;

export const RKANARY_LEXER_LANGUAGES = [
  'csharp',
  'ruby',
  'verilog',
  'vhdl',
  'kotlin',
  'perl',
  'sql',
  'xml',
  'nginx',
  'apache',
  'ini',
  'properties',
  'toml',
  'json',
  'systemd',
  'make',
  'text',
  'dcf',
  'swift',
  'scala',
  'hcl',
  'groovy',
  'lua',
  'markdown',
] as const;

export const RKANARY_RULE_FILES = [
  'both.dcf',
  'builtin.dcf',
  'c.dcf',
  'config.dcf',
  'hw.dcf',
  'java.dcf',
  'misc.dcf',
  'r.dcf',
  'repo.dcf',
  'web.dcf',
  'xfile.dcf',
] as const;

export const RKANARY_OUTPUT_FORMATS = ['text', 'sarif', 'gitlab', 'json'] as const;
export const RKANARY_SEVERITY_LEVELS = ['note', 'warning', 'error'] as const;
export const RKANARY_CLI_COMMANDS = [
  'scan',
  'slice',
  'sca',
  'facts',
  'query',
  'rules',
  'cwe',
  'languages',
] as const;

export type RkanaryTreeSitterLanguage = (typeof RKANARY_TREE_SITTER_LANGUAGES)[number];
export type RkanaryLexerLanguage = (typeof RKANARY_LEXER_LANGUAGES)[number];
export type RkanaryRuleFile = (typeof RKANARY_RULE_FILES)[number];
export type RkanaryOutputFormat = (typeof RKANARY_OUTPUT_FORMATS)[number];
export type RkanarySeverityLevel = (typeof RKANARY_SEVERITY_LEVELS)[number];
export type RkanaryCliCommand = (typeof RKANARY_CLI_COMMANDS)[number];

export interface RkanaryRule {
  id: string;
  slug: string;
  cwes: string[];
  title: string;
  level: string;
  precision: string;
  languages: string[];
  engine: string;
  description: string;
  quality: boolean;
  sourceFile: string;
}

export interface RkanaryCweEntry {
  cwe: string;
  name: string;
  abstraction: string;
  cweClass: string;
  refs: string[];
  question: string;
}

export interface RkanaryGrammarPin {
  name: string;
  repository: string;
  commit: string;
}

export interface RkanaryCatalogSummary {
  totalRules: number;
  byFile: Record<string, number>;
  byLevel: Record<string, number>;
  byPrecision: Record<string, number>;
  qualityRuleCount: number;
  totalCwes: number;
  grammarPinCount: number;
  treeSitterLanguages: readonly RkanaryTreeSitterLanguage[];
  lexerLanguages: readonly RkanaryLexerLanguage[];
}

export interface RkanaryScanCommandOptions {
  targetPath: string;
  format?: RkanaryOutputFormat;
  outputPath?: string;
  minLevel?: RkanarySeverityLevel;
  quality?: boolean;
  include?: string[];
  exclude?: string[];
}

export interface RkanaryNativeSources {
  includeDirs: string[];
  defines: string[];
  cSources: string[];
}

export const DEFAULT_ROOT_DIR = join(dirname(fileURLToPath(import.meta.url)), '..');

function splitCommaList(value: string | undefined): string[] {
  if (!value) return [];
  return value
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

/**
 * Parses an upstream rkanary DCF rule file into structured rule records.
 */
export function parseDcfRules(content: string, sourceFile = 'unknown.dcf'): RkanaryRule[] {
  const rules: RkanaryRule[] = [];
  const lines = content.split(/\r?\n/);
  let current: Record<string, string> | null = null;
  let lastKey: string | null = null;

  const flush = (): void => {
    if (!current || !current.Id) {
      current = null;
      lastKey = null;
      return;
    }
    const category = (current.Category ?? '').toLowerCase();
    const qualityFlag = (current.Quality ?? '').toLowerCase();
    rules.push({
      id: current.Id.trim(),
      slug: (current.Slug ?? '').trim(),
      cwes: splitCommaList(current.CWE),
      title: (current.Title ?? '').trim(),
      level: (current.Level ?? 'warning').trim().toLowerCase(),
      precision: (current.Precision ?? 'medium').trim().toLowerCase(),
      languages: splitCommaList(current.Languages),
      engine: (current.Engine ?? 'detect').trim().toLowerCase(),
      description: (current.Description ?? '').trim(),
      quality: qualityFlag === 'true' || qualityFlag === 'yes' || category === 'quality',
      sourceFile,
    });
    current = null;
    lastKey = null;
  };

  for (const rawLine of lines) {
    if (rawLine.trim().length === 0) {
      flush();
      continue;
    }
    if (rawLine.startsWith('#')) {
      continue;
    }
    if ((rawLine.startsWith(' ') || rawLine.startsWith('\t')) && current && lastKey) {
      current[lastKey] = `${current[lastKey]} ${rawLine.trim()}`.trim();
      continue;
    }
    const sep = rawLine.indexOf(':');
    if (sep > 0) {
      if (!current) current = {};
      const key = rawLine.slice(0, sep).trim();
      const val = rawLine.slice(sep + 1).trim();
      current[key] = val;
      lastKey = key;
    }
  }
  flush();
  return rules;
}

/**
 * Loads all rules from `inst/rules/*.dcf`.
 */
export function loadRuleCatalog(rootDir: string = DEFAULT_ROOT_DIR): RkanaryRule[] {
  const rulesDir = join(rootDir, 'inst', 'rules');
  const files = readdirSync(rulesDir)
    .filter((name) => name.endsWith('.dcf'))
    .sort();
  const allRules: RkanaryRule[] = [];
  for (const file of files) {
    const content = readFileSync(join(rulesDir, file), 'utf8');
    allRules.push(...parseDcfRules(content, file));
  }
  return allRules;
}

/**
 * Loads MITRE CWE research view entries from `inst/cwe/cwe.tsv`.
 */
export function loadCweLedger(rootDir: string = DEFAULT_ROOT_DIR): RkanaryCweEntry[] {
  const tsvPath = join(rootDir, 'inst', 'cwe', 'cwe.tsv');
  const lines = readFileSync(tsvPath, 'utf8').split(/\r?\n/);
  const entries: RkanaryCweEntry[] = [];
  for (let i = 1; i < lines.length; i += 1) {
    const line = lines[i];
    if (!line || line.trim().length === 0) continue;
    const cols = line.split('\t');
    entries.push({
      cwe: (cols[0] ?? '').trim(),
      name: (cols[1] ?? '').trim(),
      abstraction: (cols[2] ?? '').trim(),
      cweClass: (cols[3] ?? '').trim(),
      refs: splitCommaList(cols[4]),
      question: (cols[5] ?? '').trim(),
    });
  }
  return entries;
}

/**
 * Loads vendored tree-sitter runtime & grammar pins from `src/ts/PINS`.
 */
export function loadGrammarPins(rootDir: string = DEFAULT_ROOT_DIR): RkanaryGrammarPin[] {
  const pinsPath = join(rootDir, 'src', 'ts', 'PINS');
  const lines = readFileSync(pinsPath, 'utf8').split(/\r?\n/);
  const pins: RkanaryGrammarPin[] = [];
  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.length === 0 || trimmed.startsWith('#')) continue;
    const parts = trimmed.split(/\s+/);
    if (parts.length >= 3) {
      pins.push({
        name: parts[0],
        repository: parts[1],
        commit: parts[2],
      });
    } else if (parts.length === 2) {
      pins.push({
        name: parts[0],
        repository: parts[0],
        commit: parts[1],
      });
    }
  }
  return pins;
}

/**
 * Computes summary statistics across rules, CWE ledger, and tree-sitter pins.
 */
export function summarizeCatalog(rootDir: string = DEFAULT_ROOT_DIR): RkanaryCatalogSummary {
  const rules = loadRuleCatalog(rootDir);
  const cwes = loadCweLedger(rootDir);
  const pins = loadGrammarPins(rootDir);

  const byFile: Record<string, number> = {};
  const byLevel: Record<string, number> = {};
  const byPrecision: Record<string, number> = {};
  let qualityRuleCount = 0;

  for (const rule of rules) {
    byFile[rule.sourceFile] = (byFile[rule.sourceFile] ?? 0) + 1;
    byLevel[rule.level] = (byLevel[rule.level] ?? 0) + 1;
    byPrecision[rule.precision] = (byPrecision[rule.precision] ?? 0) + 1;
    if (rule.quality) qualityRuleCount += 1;
  }

  return {
    totalRules: rules.length,
    byFile,
    byLevel,
    byPrecision,
    qualityRuleCount,
    totalCwes: cwes.length,
    grammarPinCount: pins.length,
    treeSitterLanguages: RKANARY_TREE_SITTER_LANGUAGES,
    lexerLanguages: RKANARY_LEXER_LANGUAGES,
  };
}

/**
 * Builds a safe argv array for invoking rkanary via `Rscript` without shell interpolation.
 */
export function buildScanCommand(options: RkanaryScanCommandOptions): string[] {
  if (!options.targetPath || options.targetPath.trim().length === 0) {
    throw new Error('targetPath must be a non-empty string');
  }
  const argv: string[] = ['Rscript', '-e', 'rkanary::rkanary_main()', 'scan', options.targetPath];
  if (options.format) {
    argv.push('--format', options.format);
  }
  if (options.outputPath) {
    argv.push('--output', options.outputPath);
  }
  if (options.minLevel) {
    argv.push('--min-level', options.minLevel);
  }
  if (options.quality) {
    argv.push('--quality');
  }
  if (options.include && options.include.length > 0) {
    argv.push('--include', options.include.join(','));
  }
  if (options.exclude && options.exclude.length > 0) {
    argv.push('--exclude', options.exclude.join(','));
  }
  return argv;
}

/**
 * Returns the C include dirs, preprocessor defines, and source files declared in `src/Makevars`.
 */
export function getNativeSources(): RkanaryNativeSources {
  return {
    includeDirs: ['src/ts/lib/include', 'src/ts/lib/src'],
    defines: ['NDEBUG', '_DEFAULT_SOURCE'],
    cSources: [
      'src/rcts.c',
      'src/ts/lib/src/lib.c',
      'src/ts/python/parser.c',
      'src/ts/python/scanner.c',
      'src/ts/c/parser.c',
      'src/ts/cpp/parser.c',
      'src/ts/cpp/scanner.c',
      'src/ts/javascript/parser.c',
      'src/ts/javascript/scanner.c',
      'src/ts/typescript/parser.c',
      'src/ts/typescript/scanner.c',
      'src/ts/java/parser.c',
      'src/ts/php/parser.c',
      'src/ts/php/scanner.c',
      'src/ts/go/parser.c',
      'src/ts/bash/parser.c',
      'src/ts/bash/scanner.c',
      'src/ts/rust/parser.c',
      'src/ts/rust/scanner.c',
      'src/ts/html/parser.c',
      'src/ts/html/scanner.c',
      'src/ts/dockerfile/parser.c',
      'src/ts/dockerfile/scanner.c',
      'src/ts/yaml/parser.c',
      'src/ts/yaml/scanner.c',
      'src/ts/r/parser.c',
      'src/ts/r/scanner.c',
    ],
  };
}
