# Python `ScopedStatement` Module Unwrapping & Go/Python Framework Call-Model Guards

## Summary

1. **`src/engine/analyzer/python/framework-call-model.ts`**:
   - Unwraps `CompileUnit.body` when `uast4py` wraps module-level statements inside a `ScopedStatement` (`root.body = { type: 'ScopedStatement', body: [...] }`), allowing `getImportBinding` and `hasNestedBinding` to resolve FastAPI / Starlette `BackgroundTasks` imports reliably.
   - Adds a `Set<UnknownRecord>` visited guard in `hasNestedBinding` and falls back to `receiver.ast.fdef` in `getReceiverDeclaration`.
2. **`src/engine/analyzer/golang/framework-call-model.ts`**:
   - Guards nullish `input`, `input.node`, `input.analyzer`, and non-array `input.argvalues` in `processGoFrameworkCall`.
