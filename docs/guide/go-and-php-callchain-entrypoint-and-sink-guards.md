# `GoCallchainChecker` and `PhpCallchainChecker` Cross-Platform Entrypoint and Sink Guards

## Overview

This change fixes cross-platform custom entrypoint resolution, PHP file-level entrypoint binding, and null-safety guards in `src/checker/callchain/go/go-callchain-checker.ts` and `src/checker/callchain/php/php-callchain-checker.ts`:

1. **Cross-Platform Custom Entrypoint Path Matching**:
   - Normalizes Windows backslashes (`\`) to forward slashes (`/`) when matching AST `sourcefile` and `FileUtil.extractAfterSubstring(...)` against POSIX `entrypoint.filePath` entries, including receiver-method (`funcReceiverType`) Go entrypoints.
   - Preserves `entrypoint.funcReceiverType` when `main.funcReceiverType` is unset on Go method closures.
2. **PHP `ENGIN_START_FILE_BEGIN` Symbol Binding & `fregex` Fallback**:
   - Resolves `CompileUnit` file symbols from `fileManager` / `topScope.context.files` and `analyzer.symbolTable` (supporting both string UUIDs and `{ uuid }` entries) so file-level PHP callchain entrypoints bind `scopeVal` and `entryPointSymVal`.
   - Strips `<global>.` and leading `\` prefixes during `resolvePhpCallName` fallback matching and populates `fsig` fallback on `fregex`-only rules so `CallchainChecker` finding serialization never crashes on `undefined.split(...)`.
3. **Idempotent Entrypoint Collection & Null Guards**:
   - Resets `this.entryPoints = []` per `triggerAtStartOfAnalyze` run and guards nullish `analyzer`, `topScope`, `node`, and `info` arguments.
