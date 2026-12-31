# Native Resolver Array Spread, Falsy Literal Return & Call-Args Guards

## Summary of Fixes

1. **`src/engine/analyzer/common/native-resolver.ts`**:
   - Spreads `obj.push(...safeArgs)` instead of `obj.push(argvalues)` so elements are appended directly rather than wrapped in a nested array.
   - Checks `res !== undefined` instead of truthy `if (res)` in `nativeCall` and `processNativeFunction`, preserving valid falsy literal results (`false`, `0`, `""`).
   - Passes the `Literal` container `obj` (preserving `obj.qid`) rather than raw primitive `val` into `mkLiteral(res, obj)`.
   - Guards nullish `fclos`, `argvalues`, unimplemented `this?._removeMemberValueDirect`, and under-supplied `__.assertEqual` / `__.print_*` arguments.
2. **`src/engine/analyzer/common/call-args.ts`**:
   - Guards non-array `callArgs.args` and nullish `CallArg` elements in `getLegacyArgValues` and `getExplicitArgCount`.
