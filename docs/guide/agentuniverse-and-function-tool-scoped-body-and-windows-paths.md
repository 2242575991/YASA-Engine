# AgentUniverse & Function-Tool Collector Windows Path and `ScopedStatement` Guards

## Overview

This guide documents the fixes in `agentuniverse-entrypoint.ts` and `function-tool-entrypoint.ts`:

1. **Windows Module Key Normalization (`agentuniverse-entrypoint.ts`)**:
   - On Windows, `extractRelativePath('C:\\repo\\pkg\\my_agent.py', 'C:\\repo')` returns `'/\\pkg\\my_agent.py'`.
   - `normalizeModuleName` now strips all leading `.`, `/`, and `\\` characters and collapses consecutive slashes so the derived module key is `'pkg.my_agent'` instead of `'.pkg.my_agent'`, matching YAML/JSON `module: pkg.my_agent` declarations.
   - `findMethod` and `collectClassInfo` unwrap `ScopedStatement` bodies, `extractLiteralString` / `extractImportedName` accept `StringLiteral` AST nodes, and `hasAuDependency` / `collectConfigBindings` guard non-existent directories.
2. **Nested Function-Tool Discovery & Mixed Separators (`function-tool-entrypoint.ts`)**:
   - Traverses `ScopedStatement`, `ClassDefinition`, and factory `FunctionDefinition` bodies to discover nested `@function_tool` / `@tool` / `@mcp.tool` / `@app.tool` functions.
   - Resolves relative paths consistently across mixed Windows/POSIX separators, supports `StringLiteral` `name_override` values, and reads `config.entryPointAndSourceAtSameTime` dynamically at runtime.
