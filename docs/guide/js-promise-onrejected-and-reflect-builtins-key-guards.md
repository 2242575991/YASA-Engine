# JavaScript `Promise.prototype.then` `onRejected` & `Reflect` Builtin Guards

## Summary

1. **`src/engine/analyzer/javascript/common/builtins/promise.ts`**:
   - Models the optional second `onRejected` callback (`promise.then(onFulfilled, onRejected)`) so rejection taint flows through two-argument `.then(...)` handlers in addition to `.catch(...)`.
   - Guards zero-argument `resolve()` / `reject()` calls (defaulting to `UndefinedValue`) and non-string `promise?.sid` receivers.
2. **`src/engine/analyzer/javascript/common/builtins/reflect-builtins.ts`**:
   - Falls back from legacy `propertyKey.raw_value` to `propertyKey.value` / `propertyKey.sid` on `PrimitiveValue` keys so `Reflect.get`, `Reflect.set`, and `Reflect.deleteProperty` resolve concrete string/number keys reliably.
   - Guards nullish `target`, `propertyKey`, and `node?.loc`.
