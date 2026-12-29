# Go union `NewExpression` dispatch and parent/super cycle guards

This change fixes a silent soundness loss in `GoAnalyzer.processNewObject` when a constructor expression resolves to a `UnionValue`, and adds explicit visited-set cycle guards to `CallgraphChecker.prettyPrint` and `JavaTaintAbstractChecker.resolveInterfaceEntryPoint`.

中文：修复 `GoAnalyzer.processNewObject` 在构造函数目标为 `UnionValue` 时仅取 `value[0]`（丢弃其余分支污点与 `checkAtNewExprAfter` 钩子）的问题，并为 `CallgraphChecker.prettyPrint` 的 `parent` 链与 `JavaTaintAbstractChecker.resolveInterfaceEntryPoint` 的 `super` 链补充环路终止保护。本变更不触碰任何 checker 注册表或官方规则文件。

## Root causes and fixes

### 1. `GoAnalyzer.processNewObject` (`src/engine/analyzer/golang/common/go-analyzer.ts`)

At base commit `eb812a9abfc8faf6fdb41627f3519aa7ce126201`, `GoAnalyzer` overrides `Analyzer.processNewObject` with its own implementation containing:

```ts
if (fclos.vtype === 'union') {
  fclos = fclos.value[0] // FIXME
}
```

When a struct or constructor target evaluates to a `UnionValue` (for example after conditional selection or polymorphic resolution), every alternative after index `0` is silently discarded, and malformed/empty union payloads or non-object callees can dereference `undefined`.

`GoAnalyzer.processNewObject` now:

1. Evaluates `node.callee` and `node.arguments` **once** upfront on the caller state so side-effecting argument expressions are never re-executed per union branch.
2. Iteratively flattens arbitrarily nested, repeated, or cyclic `UnionValue` trees using an explicit worklist and `Set` visited guard, retaining valid constructor/type targets (`fclos`, `class`, `object`, `symbol`, including external symbolic types without `fdef`) in deterministic source order.
3. Returns `UndefinedValue` cleanly when no valid candidate exists.
4. Executes a single candidate directly on the caller `scope` and `state` with zero extra cloning overhead, while recursively binary-forking (`MemState.cloneScope` + `MemState.forkStates` + `processLRScopeInternal` + per-branch method-budget snapshot/merge + `MemState.unionValues`) across two or more candidates so branch conditions (`pcond`, `binfo`), side effects, and callsite budgets remain isolated before merging.
5. Fires `checkerManager.checkAtNewExprAfter` (passing both legacy `argvalues` and canonical `callInfo`) for each constructed branch object and returns a `UnionValue` when multiple objects are produced.

### 2. `CallgraphChecker.prettyPrint` (`src/checker/callgraph/callgraph-checker.ts`)

When formatting Go or anonymous closures without a named `FunctionDefinition`, `CallgraphChecker.prettyPrint` walks `parent = parent.parent` across `['object', 'modScope', 'fclos', 'symbol']` scopes without a cycle check. A self-referential or mutually cyclic `parent` chain causes non-termination during callgraph node emission. Adding a local `visited = new Set()` terminates cyclic chains after visiting each distinct scope once while preserving namespace ordering for all acyclic chains.

### 3. `JavaTaintAbstractChecker.resolveInterfaceEntryPoint` (`src/checker/taint/java/java-taint-abstract-checker.ts`)

In the runtime fallback loop (`while (superRef)`), walking `superRef = superRef.super` across cyclic or self-referential `super` bindings in synthetic/partial class hierarchies loops infinitely. Adding a per-class `visited = new Set()` ensures termination on non-matching cycles so later implementing classes in `analyzer.classMap` continue to resolve normally.

## Validation

Run TypeScript checks and the regression suite:

```sh
npx tsc --noEmit
npx tsc -p tsconfig.change-impact.json --noEmit
node --require tsx/cjs -e "const Mocha = require('mocha'); const m = new Mocha({ timeout: 120000 }); m.addFile('test/golang/test-go-union-new-and-cycle-guards.ts'); m.run(f => process.exit(f ? 1 : 0));"
```

- **Unit & regression tests (`test/golang/test-go-union-new-and-cycle-guards.ts`)**: 34 deterministic unit tests covering forward/reverse constructor union ordering, single-evaluation argument semantics across 13 malformed/empty/sentinel callee shapes, nested/cyclic/20,000-deep union flattening without recursion overflow, 3-way branch state & budget isolation, `CallgraphChecker` 1-node and 2-node parent cycles, and `JavaTaintAbstractChecker` indirect/cyclic `super` chains.
- **Real `uast4go` CLI scan (Linux/WSL)**: Exercises `GoAnalyzer` end-to-end via `src/main.ts` with `uast4go`, verifying SARIF emission on tainted struct field flow while keeping clean allocations unreported.
