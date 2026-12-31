# Python MCP and Inference Entrypoint Collectors Null-Safety and `ScopedStatement` Guards

## Overview

This change fixes AST traversal crashes and missed decorator/inheritance patterns in `src/engine/analyzer/python/mcp/entrypoint-collector/mcp-default-entrypoint.ts` and `src/engine/analyzer/python/inference/entrypoint-collector/inference-default-entrypoint.ts`:

1. **`mcp-default-entrypoint.ts`**:
   - Replaces unsafe `.hasOwnProperty(...)` calls on nullable or null-prototype AST nodes (`obj.id`, `obj._meta`, `decoratorObj.callee.property`) with null-safe optional chaining.
   - Recognizes both call-form `@mcp.tool(...)` (`CallExpression`) and bare `@mcp.tool` / `@server.call_tool` (`MemberAccess`) decorators, including tools nested inside factory functions or server classes.
   - Reads `config.entryPointAndSourceAtSameTime` dynamically at call time.
2. **`inference-default-entrypoint.ts`**:
   - Unwraps `ScopedStatement` class bodies (`obj.body.body`) in addition to array `obj.body` so `for..of` traversal never throws `TypeError: obj.body is not iterable`.
   - Matches qualified `MemberAccess` base classes (e.g. `maya.MayaBaseHandler`) and `TritonPythonModel` subclasses.
