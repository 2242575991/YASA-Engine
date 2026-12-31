# Gorilla Mux & go-restful Entrypoint Collector Union Handlers & Null Guards

## Background

`MuxEntryPointCollectChecker` (`src/checker/taint/go/gorilla-mux-entrypoint-collect-checker.ts`) and `RestfulEntrypointCollectChecker` (`src/checker/taint/go/restful-entrypoint-collect-checker.ts`) self-collect HTTP route handlers and mark request arguments as `GO_INPUT` taint sources.

Three classes of soundness and stability defects existed in both collectors:

1. **Null-dereference & circular `JSON.stringify` `TypeError` crashes**:
   - Both `triggerAtSymbolInterpretOfEntryPointAfter` implementations evaluated `info?.entryPoint.functionName === 'main'` (missing `?.` on `entryPoint`), throwing `TypeError` whenever `info` omitted `entryPoint`.
   - Both `collectRouteRegistry` implementations evaluated `arg?.ast.node.loc` (missing `?.` on `ast` and `node`), assumed `analyzer.entryPoints` was pre-initialized, and serialized `loc` via `JSON.stringify(arg.ast.node.loc)` (throwing on circular parent AST references and colliding on same-line inline closures).
2. **`UnionValue` conditional handler loss**:
   - Conditional handler variables (`vtype === 'union'`) passed to `HandleFunc` / `HandlerFunc` / `To` / `Filter` were skipped because only direct `vtype === 'fclos'` values were checked.
3. **Subrouter / RouteBuilder receiver coverage**:
   - Gorilla Mux chained `Route.HandlerFunc(...)` and typed `mux.Router` / `mux.Route` QIDs were not matched by the single `NewRouter()` string prefix, and `go-restful` `RouteBuilder` QIDs were not matched alongside `WebService`.

## Fix Summary

- Added cycle-safe `unwrapMuxHandlerCandidates` / `unwrapRestfulHandlerCandidates` helpers supporting nested array, `Set`, and object-backed `union` containers.
- Replaced `JSON.stringify(loc)` with circular-safe `buildMuxHandlerDedupKey` / `buildRestfulHandlerDedupKey` incorporating function identity (`qid` / `sid` / AST name).
- Added optional-chaining guards (`info?.entryPoint?.functionName`, `fnVal?.ast?.node`), `analyzer.entryPoints` initialization, Gorilla Mux `HandlerFunc` + `Router`/`Route` QID matching, and `go-restful` `RouteBuilder` QID matching.
