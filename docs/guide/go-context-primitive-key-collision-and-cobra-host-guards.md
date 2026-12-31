# Go Context Primitive-Key Collision & Cobra Context Host Guards

## Summary

1. **`src/engine/analyzer/golang/common/builtins/go-context-builtins.ts`**:
   - Prevents distinct primitive keys (such as `"userID"` vs `"role"`, both `rtype = "string"`) from colliding in `isSameGoContextKey`, while preserving struct-type equality for custom Go context key types (`type authKey struct{}`).
   - Traverses intermediate wrapper contexts (`WithCancel` / `WithTimeout`) that carry `GO_CONTEXT_PARENT_FIELD` without `GO_CONTEXT_VALUE_FIELD`, and adds a `Set<Value>` visited guard to prevent cyclic parent recursion.
2. **`src/engine/analyzer/golang/cobra/cobra-context-model.ts`**:
   - Validates `host` before `WeakMap` access in `setCobraContextFallback` / `getCobraContextFallback` and guards non-array `argvalues`.
