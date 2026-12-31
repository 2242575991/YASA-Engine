# Python Taint Overload AST Wrapper / `fileBegin` Paths & Java Logical Entrypoint Key Guards

## Background

1. **Overwritten `cloned.ast` wrapper on line-matched overloaded functions in `PythonTaintChecker`**:
   - When `funCallEntryPoint.funcLocStart` matched an entry in `valFunc.overloaded`, `PythonTaintChecker` wrote `cloned.ast.fdef = clonedDef; cloned.ast = clonedDef`, overwriting the `{ node, fdef }` `AstRef` container with a raw AST node and leaving `cloned.ast.node` and `cloned.ast.fdef` undefined.
2. **Missing path separator & `{ uuid }` dereference on `fileBegin` custom entrypoints**:
   - `${Config.maindir}${fileEntryPoint.filePath}` concatenated paths without a separator whenever `Config.maindir` lacked a trailing `/`, missed entries on mixed Windows/POSIX separators, and only passed raw `fileManager[fullFilePath]` values to `symbolTable.get(...)` (failing on `{ uuid }` wrapper entries).
3. **`ast.fdef.loc` fallback & cross-platform separator normalization in `getJavaLogicalEntrypointKey`**:
   - `getJavaLogicalEntrypointKey` only inspected `entryPointSymVal?.ast?.node?.loc` and left Windows backslashes / lowercase drive letters unnormalized, splitting identical logical entrypoints across distinct collector keys.

## Changes

- Preserved `{ ...(cloned.ast || {}), node: clonedDef, fdef: clonedDef }` on overloaded Python entrypoint clones, joined `fileBegin` paths via `path.join` with normalized `fileManager` / `{ uuid }` resolution, and added defensive null guards.
- Added `ast?.fdef?.loc` fallback and cross-platform path normalization in `getJavaLogicalEntrypointKey`.
