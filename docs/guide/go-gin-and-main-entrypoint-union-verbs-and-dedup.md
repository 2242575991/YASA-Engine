# Go Gin and Main Entrypoint Collector Route Verbs, Union Handlers, and Deduplication Guards

## Overview

This change hardens `src/engine/analyzer/golang/gin/entrypoint-collector/gin-default-entrypoint.ts` and `src/engine/analyzer/golang/common/entrypoint-collector/go-default-entrypoint.ts`:

1. **`gin-default-entrypoint.ts`**:
   - Adds missing Gin HTTP registration methods (`PATCH`, `HEAD`, `OPTIONS`, `Any`) to `RouteRegistryProperty` and removes the duplicate `'BindQuery'` entry from `defaultGinTaintSource`.
   - Expands union handler arrays (`Array.isArray(arg)`) in `collectRouteRegistry` so conditional handler assignments register every concrete handler branch.
   - Adds a visited-set cycle guard and `Object.prototype.hasOwnProperty.call` check to `lookupInScopeChain`, and deduplicates `getGinDefaultEntrypoint` closures with nullish `packageManager` safety.
2. **`go-default-entrypoint.ts`**:
   - Guards nullish `packageManager` inputs and deduplicates `main` closures by `ast.fdef ?? ast.node`.
