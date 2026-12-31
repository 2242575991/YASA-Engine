# Go Gin & Default Taint Entrypoint, Multi-Sink, and Null Guards

## Background

1. **Premature entrypoint exit on Go libraries without `main()` in `GoDefaultTaintChecker`**: `prepareEntryPoints` returned immediately when `GoEntryPoint.getMainEntryPoints` was empty, skipping both `getAllEntryPointsUsingCallGraph` boundary entrypoints and user-configured `ruleConfigEntryPoints`.
2. **Single-rule truncation in `GoDefaultTaintChecker.checkByNameAndClassMatch`**: Only `matchedRules[0]` was evaluated, allowing a broad rule on an untainted argument position to shadow a specific sink rule on a tainted argument position.
3. **`TypeError` crashes & Windows custom `filePath` mismatch in `GinTaintChecker` / `GoDefaultTaintChecker`**:
   - `GinTaintChecker.triggerAtFunctionCallBefore` accessed `fclos.object` without optional chaining, crashing when `fclos` was `undefined`.
   - `GinTaintChecker.triggerAtSymbolInterpretOfEntryPointAfter` accessed `info?.entryPoint.functionName` without `?.` on `entryPoint`.
   - Custom `ruleConfigEntryPoints` accessed `n?.ast?.node?.id.name` without `?.` (crashing on anonymous Go closures) and compared raw Windows backslashes against forward-slash `entrypoint.filePath`.

## Changes

- Continued callgraph and custom entrypoint resolution in `GoDefaultTaintChecker.prepareEntryPoints` when `main()` is absent, and iterated all `matchedRules` in `checkByNameAndClassMatch`.
- Guarded `fclos?.object`, `info?.entryPoint?.functionName`, `id?.name`, and nullish analyzer/package states across `GinTaintChecker` and `GoDefaultTaintChecker`, with normalized cross-platform `filePath` comparisons.
