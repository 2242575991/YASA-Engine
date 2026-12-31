# Go Main Entrypoint & `net/http` Taint Source Guards

## Background

1. **Multi-package Go `main` collapse & re-run accumulation in `MainEntrypointCollectChecker`**:
   - `_.uniqBy(mainEntryPoints, (value) => value.ast.fdef)` collapsed distinct `cmd/*/main.go` closures into a single entry whenever closures stored their AST on `ast.node` without `ast.fdef` (mapping every item to `undefined`).
   - `this.entryPoints` was not reset at the start of `prepareEntryPoints`, and missing `topScope.context.packages` threw `TypeError`.
2. **Dropped `FuncCallArgTaintSource` & string `definiteType` miss in `GoHttpTaintChecker`**:
   - `prepareEntryPoints` destructured `FuncCallArgTaintSource` from `GoHttpEntryPoint.getGoHttpEntryPointAndSource()`, checked `!_.isEmpty(FuncCallArgTaintSource)`, and then omitted merging it into `checkerRuleConfigContent.sources` (while also duplicating rules on repeated calls).
   - Chained `.Query().Get()` compensation checked `AstUtil.prettyPrint(fclos?.rtype?.definiteType) === '*http.Request'`, missing Go closures where `definiteType` is stored as a string (`'*http.Request'` or `'*net/http.Request'`).

## Changes

- Reset `this.entryPoints` in `MainEntrypointCollectChecker.prepareEntryPoints`, added `analyzer?.topScope?.context?.packages` null guards, and deduplicated `main` closures by `ast.fdef ?? ast.node ?? qid`.
- Merged and deduplicated `FuncCallArgTaintSource`, `TaintSource`, and `FuncCallReturnValueTaintSource` in `GoHttpTaintChecker.prepareEntryPoints`, supported string & `*net/http.Request` `definiteType` values, and added nullish trigger guards.
