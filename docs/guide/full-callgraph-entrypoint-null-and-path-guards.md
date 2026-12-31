# Full CallGraph & Entrypoint Null, Prototype, and Cross-Platform Path Guards

## Background

`src/checker/common/full-callgraph-file-entrypoint.ts` contained several crash and cross-platform path hazards:

1. **Windows backslash path handling & partial `loc` crash in `printLoc`**: `sourcefile.split('/')` did not split Windows `\` paths, and `ast?.loc?.start.line` / `end.line` threw `TypeError` when `loc` lacked `start` or `end`.
2. **Prototypeless `fclos` and missing `parent.ast` guard in `prettyPrint`**: `fclos.__proto__.constructor.name` crashed on `Object.create(null)` values, and `fclos.parent?.ast.fdef?.type` threw `TypeError` whenever `fclos.parent` existed without an `.ast` property.
3. **Uncaught state corruption in `makeFullCallGraph`**: If `analyzer.executeCall` threw during full call-graph construction, `analyzer.checkerManager` was left replaced by the temporary callgraph `CheckerManager` and `config.makeAllCG` remained `true`.
4. **Dangling/undefined edge & `maindirPrefix` guards**: `restoreNodeFromReferences(undefined)` crashed on dangling graph references, `sourcefile?.startsWith(config.maindirPrefix)` crashed on `.substring(config.maindirPrefix.length)` when `config.maindirPrefix` was `undefined` and `sourcefile` began with `"undefined"`, and `getNodeInCallGraphByLoc` checked `nodes.length === 0` instead of `nodes.size === 0` on `Map`.

## Changes

- Split `sourcefile` on `/[\\/]/` and added optional chaining on `loc.start?.line` / `loc.end?.line` in `printLoc`.
- Replaced `__proto__` access with `Object.getPrototypeOf(fclos)?.constructor?.name` and guarded `fclos.parent?.ast?.fdef` in `prettyPrint`.
- Wrapped `makeFullCallGraph` in `try ... finally` so `analyzer.checkerManager`, `config.makeAllCG`, and rule-loading flags are always restored, with null-safe `topScope?.context?.funcs` and `funcSymbol?.ast?.fdef` checks.
- Added `stripMaindirPrefix`, null-safe `restoreNodeFromReferences`, `Map.size` check in `getNodeInCallGraphByLoc`, and null-safe `fileManager` / `symbolTable` / `sourceLine` guards across entrypoint collectors.
