# Go urfave/cli v2/v3 & sync.Once.Do Union Closures & Null Guards

## Background

`urfaveCliChecker` (`src/checker/taint/go/urfave-cli-checker.ts`) and `syncOnceDoChecker` (`src/checker/taint/go/sync-once-do-checker.ts`) model Go `github.com/urfave/cli` command entrypoints and `sync.Once.Do` single-execution initialization closures.

Key defects existed in both built-in checkers:

1. **`urfaveCliChecker` missed `urfave/cli/v2` & `v3`, `Command` structs, `Before`/`After` hooks, and `UnionValue` actions**:
   - `builtInObjectList` strictly matched `'github.com/urfave/cli.NewApp()'`, missing `<global>.packageManager.github.com/urfave/cli...`, `github.com/urfave/cli/v2.App`, and `github.com/urfave/cli/v2.Command` assignments.
   - `JSON.stringify(node.right.loc)` threw `TypeError` when `node.right` was missing or `loc` contained circular references, and `analyzer.entryPoints` lacked array initialization.
2. **`syncOnceDoChecker` crashed on undefined `fclos` and locationless calls**:
   - `syncOnceDoQidRegex.test(fclos.qid)` threw `TypeError: Cannot read properties of undefined (reading 'qid')` on unresolved indirect Go calls where `fclos` was `undefined`.
   - `JSON.stringify(node.loc)` returned `undefined` when `node.loc` was absent, permanently blocking all subsequent locationless `sync.Once.Do` calls after the first one, and threw on circular `loc` objects.
   - Conditional `UnionValue` closures passed to `once.Do(fn)` were skipped.

## Fix Summary

- Added `urfave/cli` v1/v2/v3 `NewApp()`/`App`/`Command` QID matching, `Action`/`Before`/`After` hook coverage, cycle-safe `UnionValue` unwrapping, circular-safe dedup keys, and `main`-exit reset in `urfaveCliChecker`.
- Added null-safe `fclos?.qid` / `node?.arguments` guards, cycle-safe `UnionValue` closure execution, circular-safe callsite+closure dedup keys, and `main`-exit reset in `syncOnceDoChecker`.
