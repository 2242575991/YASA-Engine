# Tornado & Python `http.server` Entrypoint Collector Guards

## Overview

This guide documents the AST unwrapping and qualified inheritance fixes in `tornado-entrypoint.ts` and `httpserver-entrypoint.ts`:

1. **`ScopedStatement` Class Body Unwrapping**:
   - Python UAST `ClassDefinition` nodes produced by `uast4py` wrap class members in `{ type: 'ScopedStatement', body: [...] }`.
   - Both `tornado-entrypoint.ts` (`registerPreparedBodyAttributeReads`, `registerHandlerMethods`, and `collectTopLevelClassDefinitions`) and `httpserver-entrypoint.ts` (`collectTopLevelClassDefinitions` and `findHttpServerEntryPointAndSource`) now unwrap `ScopedStatement` bodies cleanly.
2. **Tornado `WebSocketHandler` & Dynamic Source Toggle**:
   - `tornado-entrypoint.ts` recognizes `WebSocketHandler` (`open`, `on_message`) in addition to `RequestHandler` and reads `config.entryPointAndSourceAtSameTime` dynamically at invocation time.
3. **Qualified `http.server` / `socketserver` Base Classes**:
   - `httpserver-entrypoint.ts` extracts terminal `MemberAccess` base class names (such as `http.server.BaseHTTPRequestHandler` and `socketserver.ThreadingTCPServer`) across static and runtime handler checks, and excludes bare SDK base class stubs in `findFilesWithHttpHandlers`.
