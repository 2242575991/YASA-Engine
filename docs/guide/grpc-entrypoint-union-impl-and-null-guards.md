# Go gRPC Entrypoint Collector Union Implementations & Null Guards

## Background

`GRpcEntrypointCollectChecker` (`src/checker/taint/go/gRpc-entrypoint-collect-checker.ts`) scans generated `.pb.go` / `_grpc.pb.go` compile units for `*Server` interfaces and `Register*Server` functions, then resolves concrete service methods and marks gRPC request arguments (`1:`) as `GO_INPUT` taint sources.

Several crash and soundness issues affected Go gRPC analysis:

1. **Null-dereference & circular `JSON.stringify` `TypeError` crashes**:
   - `triggerAtFunctionCallBefore` evaluated `fclos.qid in registerServerPoints` without checking `fclos`, throwing `TypeError` on unresolved indirect calls where `fclos` is `undefined`.
   - `triggerAtFunctionCallBefore` checked `argvalues.length < 1` before reading `argvalues[1]`.
   - `searchServiceEntryPoints` evaluated `n?.ast?.node?.id.name` (missing `?.` on `id`), throwing `TypeError` when `_field` contained anonymous helper closures (`id: null`), serialized `loc` via `JSON.stringify(ep.ast.node.loc)`, and assumed `analyzer.entryPoints` was pre-initialized.
   - `triggerAtSymbolInterpretOfEntryPointAfter` evaluated `info?.entryPoint.functionName` without `?.` on `entryPoint`.
2. **`UnionValue` gRPC server implementations ignored**:
   - When `Register*Server(grpcServer, impl)` received a conditional `vtype === 'union'` service implementation (`prodImpl` vs `canaryImpl`), `AstUtil.satisfy(..., prop === '_field')` did not unwrap `union.value`, missing all gRPC service entrypoints.

## Fix Summary

- Added cycle-safe `unwrapGrpcImplCandidates` and circular-safe `buildGrpcHandlerDedupKey`.
- Added null-safe optional chains across `triggerAtCompileUnit`, `collectInterfaceEntryPoints`, `triggerAtFunctionCallBefore`, `searchServiceEntryPoints`, and `triggerAtSymbolInterpretOfEntryPointAfter`, plus `Object.prototype.hasOwnProperty.call` lookup on `registerServerPoints`.
