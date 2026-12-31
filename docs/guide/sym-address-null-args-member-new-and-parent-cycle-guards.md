# Symbolic Address MemberAccess `NewExpression` & Cycle/Null Guards

## Overview

`src/engine/analyzer/common/sym-address.ts` converts AST nodes and symbolic values into deterministic string keys:

1. **`NewExpression` Callee Resolution**:
   - Previously `new ${node.callee.name}(${sid})` threw `TypeError` when `node.callee` was nullish and rendered `new undefined(...)` whenever `node.callee` was a `MemberAccess` (`new pkg.Client(...)`).
   - Now falls back to `toStringIDCached(node.callee, visited)` when `node.callee?.name` is absent.
2. **Nullish Children & Parent-Cycle Guards**:
   - Guards non-array `elements` / `arguments` on `TupleExpression`, `CallExpression`, and `NewExpression`.
   - Tracks visited `parent` nodes in `case 'object'`, checks iterability in `case 'union'`, and iterates own keys only in `case 'BVT'`.
