# Python Import Resolver Windows Parent Relative Imports, Cache Hashing, and First-Arg Callee Guards

## Overview

This change fixes three core Python analyzer bugs across `python-import-resolver.ts`, `python-entrypoint-source.ts`, and `first-arg-callee-resolver.ts`:

1. **Windows Parent Relative Import Resolution & Full File-List Cache Hashing (`python-import-resolver.ts`)**:
   - Replaces `path.sep + targetParts.join(path.sep)` in `resolveRelativeTarget` (which prepended `\` before Windows drive letters such as `\C:\repo\pkg`, breaking multi-dot relative imports on Windows) with iterative `path.dirname(...)` traversal.
   - Hashes every entry in `fileList` inside `getFileListHash` rather than only `length`, `fileList[0]`, and `fileList[last]`, eliminating stale `fileListCache` collisions when middle files change.
2. **Null-Safe Parameter Source Extraction (`python-entrypoint-source.ts`)**:
   - Guards nullish `param` elements, missing `param.id?.name` (e.g. tuple/destructuring parameters), and partial `funcAst.loc?.start?.line` / `end?.line` metadata.
3. **Direct-Imported `to_thread` & Legacy `argvalues` Propagation (`first-arg-callee-resolver.ts`)**:
   - Matches direct-imported `from asyncio import to_thread` / `from functools import partial` calls via `fclos?.qid` / `fclos?.sid` when `callee` is a bare `Identifier`, and populates `callArgs.args` from `remainingArgvalues` when `originalCallInfo.callArgs.args` is empty.
