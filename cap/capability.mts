/**
 * @file cap/capability.mts
 * @description Awesome-OS Native Capability entrypoint for `io.github.awesome-os.cap-rkanary`.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
import {
  buildScanCommand,
  DEFAULT_ROOT_DIR,
  getNativeSources,
  loadCweLedger,
  loadGrammarPins,
  loadRuleCatalog,
  RKANARY_CAPABILITY_ID,
  RKANARY_CLI_COMMANDS,
  RKANARY_LEXER_LANGUAGES,
  RKANARY_LICENSE,
  RKANARY_OUTPUT_FORMATS,
  RKANARY_TREE_SITTER_LANGUAGES,
  summarizeCatalog,
  type RkanaryCatalogSummary,
  type RkanaryCweEntry,
  type RkanaryGrammarPin,
  type RkanaryNativeSources,
  type RkanaryRule,
  type RkanaryScanCommandOptions,
} from './index.mts';

export interface RkanaryCapabilityManifest {
  readonly schemaVersion: 1;
  readonly id: typeof RKANARY_CAPABILITY_ID;
  readonly name: string;
  readonly license: typeof RKANARY_LICENSE;
  readonly kinds: readonly ['forensics', 'security', 'sast'];
  readonly isolation: 'native-abi';
  readonly provides: readonly string[];
  readonly cliCommands: readonly string[];
  readonly outputFormats: readonly string[];
}

export const capabilityManifest: RkanaryCapabilityManifest = {
  schemaVersion: 1,
  id: RKANARY_CAPABILITY_ID,
  name: 'Awesome-OS rkanary Semantic Code Analysis & Taint Tracking Capability',
  license: RKANARY_LICENSE,
  kinds: ['forensics', 'security', 'sast'],
  isolation: 'native-abi',
  provides: [
    'rkanary.rules',
    'rkanary.cwe',
    'rkanary.grammars',
    'rkanary.scanCommand',
    'rkanary.nativeSources',
  ],
  cliCommands: RKANARY_CLI_COMMANDS,
  outputFormats: RKANARY_OUTPUT_FORMATS,
};

export interface RkanaryCapability {
  readonly manifest: RkanaryCapabilityManifest;
  listRules(): RkanaryRule[];
  findRulesByCwe(cweId: string): RkanaryRule[];
  listCwes(): RkanaryCweEntry[];
  listGrammarPins(): RkanaryGrammarPin[];
  getCatalogSummary(): RkanaryCatalogSummary;
  getSupportedLanguages(): {
    treeSitter: readonly string[];
    lexer: readonly string[];
  };
  buildScanCommand(options: RkanaryScanCommandOptions): string[];
  getNativeSources(): RkanaryNativeSources;
}

export function createRkanaryCapability(rootDir: string = DEFAULT_ROOT_DIR): RkanaryCapability {
  return {
    manifest: capabilityManifest,
    listRules: () => loadRuleCatalog(rootDir),
    findRulesByCwe: (cweId: string) => {
      const normalized = cweId.trim().toUpperCase().startsWith('CWE-')
        ? cweId.trim().toUpperCase()
        : `CWE-${cweId.trim()}`;
      return loadRuleCatalog(rootDir).filter((r) =>
        r.cwes.some((c) => c.toUpperCase() === normalized),
      );
    },
    listCwes: () => loadCweLedger(rootDir),
    listGrammarPins: () => loadGrammarPins(rootDir),
    getCatalogSummary: () => summarizeCatalog(rootDir),
    getSupportedLanguages: () => ({
      treeSitter: RKANARY_TREE_SITTER_LANGUAGES,
      lexer: RKANARY_LEXER_LANGUAGES,
    }),
    buildScanCommand,
    getNativeSources,
  };
}
