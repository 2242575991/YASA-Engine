# `ASTManager` Primitive Guard & `SymbolTableManager` `fdef` / `_qid` UUID Fallback

## Overview

This guide documents two reliability fixes in `ast-manager.ts` and `symbol-table-manager.ts`:

1. **`ASTManager.register` Primitive Input Guard (`src/engine/analyzer/common/ast-manager.ts`)**:
   - After string-to-`Identifier` coercion, `register` checks `typeof ast === 'object'` so accidental numeric or boolean primitives return `null` instead of throwing a strict-mode `TypeError` when attaching `_meta`.
2. **`SymbolTableManager.calculateUUID` `fdef` & `_qid` Fallbacks (`src/engine/analyzer/common/symbol-table-manager.ts`)**:
   - Falls back to `unit.ast?.fdef?._meta?.nodehash` and `unit.ast?._meta?.nodehash` when `unit.ast?.node` is unset (such as `FunctionValue` closures whose definition lives on `ast.fdef`), and falls back to `unit._qid` when `unit.qid` is unset, avoiding UUID hash collisions across sibling closures.
