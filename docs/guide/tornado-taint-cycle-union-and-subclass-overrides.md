# Tornado Taint Checker Cycle Guards, Union Handlers & Subclass Overrides

## Background

`TornadoTaintChecker` (`src/checker/taint/python/tornado-taint-checker.ts`) and `tornado-util.ts` discover Tornado `Application` / `RuleRouter` / `add_handlers` route tables, resolve `RequestHandler` classes, register HTTP method entrypoints, and mark URL path parameters as `PYTHON_INPUT` taint sources.

Four soundness and crash defects affected real-world Tornado applications:

1. **Unbounded recursion on cyclic route/AST graphs**:
   - `registerRoutesFromValue` and `finishRoute` traversed nested route tuples, collections, and unions without a `visited` set, and `isTornadoCall` walked `current = current.object || current.callee` without cycle or null-`callee` guards.
2. **`finishRoute` truncated `UnionValue` handlers to `h.value[0]`**:
   - When a route selected conditionally between handlers (or had an uninitialized branch `[undefine, AdminHandler]` or `[V1Handler, V2Handler]`), `h = h.value[0]` dropped all subsequent handler classes.
3. **Subclass `<localDef_*>` override blindness & `buildClassSymbol` parameter loss**:
   - `registerEntryPoints` only matched bare `'get' | 'post' | 'put' | 'delete' | 'patch'`, missing PythonAnalyzer `<localDef_get>` subclass overrides as well as `'head'` and `'options'` handlers.
   - `buildClassSymbol` assigned `ast: m` instead of `ast: { node: m, fdef: m }`, causing `fclos.ast?.fdef?.parameters` to evaluate to `undefined` and dropping all URL path parameter taint sources whenever fallback class construction ran.
4. **Null guards on `loads` / `triggerAtMemberAccess` / unnamed parameters**:
   - Guarded `Array.isArray(argvalues)` on `loads`/`load`, `!info?.res` on `triggerAtMemberAccess`, `analyzer.entryPoints` / `sourceScope.value` initialization, and unnamed `*args`/`**kwargs` parameters.
