# @awesome-os/cap-rkanary

Awesome-OS Native Capability wrapping [rootcoder007/rkanary](https://github.com/rootcoder007/rkanary) for the `edition-forensic-lab` edition.

## What It Is

**rkanary** is a semantic code analysis, taint tracking, and SAST engine for R and polyglot repositories:

- **768 CWE-mapped rules** across 11 DCF packs in `inst/rules/*.dcf` (covering MITRE's 956-entry CWE research view in `inst/cwe/cwe.tsv`).
- **Vendored tree-sitter runtime & 14 grammars** in `src/ts/` (`r`, `python`, `c`, `cpp`, `javascript`, `typescript`, `java`, `php`, `go`, `bash`, `rust`, `html`, `dockerfile`, `yaml`), plus a comment/string lexer for 24 additional languages and config formats.
- **Output formats**: plain text, SARIF 2.1.0, GitLab SAST, and JSON.
- **Core R engine** in `R/` (`ast.R`, `cfg.R`, `taint.R`, `engine.R`, `sarif.R`, `sca.R`, `scan.R`, `query.R`, `xfile.R`, etc.) with zero runtime dependencies beyond base R (`stats`, `utils`).

## Awesome-OS Capability Surface

Zero-dependency TypeScript (`erasableSyntaxOnly` `.mts`):

- `cap/index.mts` — Typed metadata, DCF rule parser, CWE ledger loader, tree-sitter pin loader, catalog summarizer, safe `Rscript` argv builder, and native C source manifest (`src/Makevars`).
- `cap/capability.mts` — Native Capability entrypoint (`io.github.awesome-os.cap-rkanary`) exporting `capabilityManifest` and `createRkanaryCapability()`.
- `manifest.json` — Awesome-OS capability manifest with SemVer-Triplet versioning and `prebuilt: "prebuilt/manifest"`.
- `scripts/build-prebuilt.mts` — Delegates SemVer-Triplet computation & OCI-CAS packing to `awesome-os/buildchain`.

## Commands

```sh
npm test
npm run build:prebuilt
```

## License

- Upstream `rkanary` is licensed under **GPL-3.0-or-later** (see [LICENSE.md](LICENSE.md)).
- Vendored tree-sitter runtime and grammars under `src/ts/` are MIT-licensed, and ICU macros under `src/ts/lib/src/unicode/` are under the Unicode-DFS-2016 license. See [inst/COPYRIGHTS](inst/COPYRIGHTS) and [inst/cwe/LICENSE](inst/cwe/LICENSE).
