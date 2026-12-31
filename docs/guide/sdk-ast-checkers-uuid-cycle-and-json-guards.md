# SDK AST Checkers UUID, Cycle, Cross-Platform Path, and JSON Guards

## Background

1. **Modern `fileManager` `{ uuid }` / `ast.node` resolution miss in `GetFileAstChecker`**: `GetFileAstChecker` only dereferenced string entries prefixed with `symuuid_` and only read `fileValue.astNode`, returning empty output for modern YASA `fileManager` `{ uuid }` objects, arbitrary string UUIDs, or `fileValue.ast.node` symbols. It also missed entries when query path separators or Windows drive-letter casing differed from `fileManager` keys, and threw `TypeError: Converting circular structure to JSON` on non-`parent` AST cycles.
2. **Unhandled `JSON.parse` crash & missing `SourceLine` fallback in `GetAstSourceCodeChecker`**: Calling `handleOutput()` with empty or malformed JSON input threw an uncaught `SyntaxError`, and non-string returns from `SourceLine.getCodeByLocation` skipped the `AstUtil.prettyPrint` fallback.

## Changes

- Updated `GetFileAstChecker` to support string UUIDs, `{ uuid }` wrapper entries, `ast.node` / `astNode` / `CompileUnit` symbols, cross-platform separator and drive-letter normalized `fileManager` lookup, and ancestor-stack cycle-safe `JSON.stringify` serialization (preserving shared non-cyclic DAG nodes).
- Guarded `GetAstSourceCodeChecker` against invalid `args`, empty/malformed JSON input, and empty/non-string `SourceLine.getCodeByLocation` results.
