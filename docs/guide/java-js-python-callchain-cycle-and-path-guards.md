# `JavaCallchainChecker`, `JsCallchainChecker`, and `PythonCallchainChecker` Cycle, Regex, and Path Guards

## Overview

This change resolves runtime crashes, dead regex sink rules, cyclic `_this` stack overflows, and cross-platform path mismatches across `JavaCallchainChecker`, `JsCallchainChecker`, and `PythonCallchainChecker`:

1. **`JavaCallchainChecker` (`src/checker/callchain/java/java-callchain-checker.ts`)**:
   - Instantiates `new Scoped(...)` properly when building custom `packageName` entrypoint scopes (fixing `TypeError: Class constructor Scoped cannot be invoked without 'new'`).
   - Normalizes slash-delimited (`com/example/ReportService`) and leading/trailing dot `packageName` strings and Windows backslash fallback `filePath` checks.
2. **`JsCallchainChecker` (`src/checker/callchain/js/js-callchain-checker.ts`)**:
   - Adds a `visited` set cycle guard in `getObj(fclos)` to prevent `RangeError: Maximum call stack size exceeded` on cyclic `_this` references.
   - Guards undefined `fieldT` on unmatched file-level custom entrypoints, guards `callee.property?.name`, and normalizes `/` vs `\` paths in `backfillEntrypoints`.
3. **`PythonCallchainChecker` (`src/checker/callchain/python/python-callchain-checker.ts`)**:
   - Restores `fregex`-only sink matching in `checkByFieldMatch` and populates `fsig` fallback (`rule.fsig || rule.fregex`) so `CallchainChecker` finding construction succeeds cleanly.
   - Adds a `visited` set cycle guard in `getObj(fclos)`, cross-platform `fclosIndex` lookup, null-AST filtering, and `path.join` + `{ uuid }` `fileBegin` resolution.
