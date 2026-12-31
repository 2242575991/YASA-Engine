# Python http.server Taint Checker Union Handlers, Subclass Overrides & Null Guards

## Background

`HttpServerTaintChecker` (`src/checker/taint/python/httpserver-taint-checker.ts`) detects `BaseHTTPRequestHandler` / `SimpleHTTPRequestHandler` subclasses, registers `do_*` HTTP verb entrypoints, and marks `self.rfile.read()`, `self.path`, `self.headers`, and `self` parameters as `PYTHON_INPUT` taint sources.

Three defects affected real-world Python `http.server` codebases:

1. **Conditional `UnionValue` handler classes ignored**:
   - `triggerAtFunctionCallAfter` checked `arg.vtype === 'class' || arg.vtype === 'scope'` directly, skipping conditional handler class arguments (`HandlerCls = DevHandler if debug else ProdHandler; HTTPServer(addr, HandlerCls)`) represented as `vtype === 'union'`.
2. **Subclass `<localDef_do_*>` override blindness**:
   - When a handler subclass overrode `do_GET` / `do_POST` inherited from a custom base handler class, `classValue[methodName]` selected the base stub instead of PythonAnalyzer's `<localDef_do_*>` subclass override.
3. **Null-dereference crashes**:
   - `triggerAtFunctionCallAfter` and `triggerAtMemberAccess` lacked null guards on `info` / `info.res`, and `tryRegisterHttpHandlerEntryPoints` assumed `analyzer.entryPoints` and `this.sourceScope.value` were pre-initialized.

## Fix Summary

- Added cycle-safe `unwrapHttpHandlerCandidates` for `ret` and `argvalues`.
- Preferred `classValue['<localDef_' + methodName + '>']` when present in `tryRegisterHttpHandlerEntryPoints`.
- Added null/array initialization guards and deduplicated `sourceScope.value` entries.
