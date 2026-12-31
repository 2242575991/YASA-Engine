# Django Taint Checker Cross-Platform Path Normalization & Null Guards

## Background

`DjangoTaintChecker` (`src/checker/taint/python/django-taint-checker.ts`) discovers Django `urlpatterns` routes, resolves function-based views (FBVs) and class-based views (CBVs), registers entrypoints, and injects `PYTHON_INPUT` taint sources for HTTP `request`, URL path parameters, and `self.kwargs` / `self.args`.

Four defects affected Windows scans and modern annotated Python codebases:

1. **Windows backslash & root-relative path blindness**:
   - `triggerAtCompileUnit` checked `!fileName.endsWith('/urls.py')`, rejecting 100% of Windows `sourcefile` paths (e.g. `<repo>\myproject\urls.py`) and root-relative `urls.py`, leaving `registerFile` empty and disabling Django route discovery on Windows.
   - `resolveViewFromModules` and `resolveClassSymbolFromModules` hardcoded POSIX `/` checks (`endsWith('/views.py')`, `includes('/' + moduleName + '/')`), failing against Windows `modules.members` map keys.
   - `cbvSourceFiles` stored raw unnormalized `sourcefile` strings, missing `self.kwargs` / `self.args` taint injection when `sourcefile` separators or Windows drive-letter casing differed.
2. **PEP 526 null-initializer & destructuring `TypeError` crashes**:
   - `triggerAtCompileUnit` evaluated `exp.init.type !== 'ImportExpression'` without null-checking `exp.init`, throwing `TypeError: Cannot read properties of null (reading 'type')` whenever `urls.py` contained an uninitialized type-annotated variable (`app_name: str`).
   - `triggerAtAssignment` accessed `node.left.name` without optional chaining, and `registerFuncViewEntrypoint` accessed `param.id.name` and `param.loc.start.line` without optional chaining.
3. **Multi-parameter route source truncation**:
   - `registerFuncViewEntrypoint` and `registerClassViewEntrypointsFromSym` only marked `targetSrcName[0]`, silently dropping all 2nd+ URL path parameters on routes such as `orgs/<int:org_id>/repos/<slug:repo_id>/`.
4. **Union view resolution**:
   - Conditional view expressions evaluating to `vtype === 'union'` were ignored rather than unwrapping their `fclos` branches.

## Fix Summary

- Added `normalizeDjangoPath`, `isDjangoUrlsFile`, `matchesDjangoModuleFile`, and `matchesDjangoPackageOrModule` so Windows `\`, mixed drive-letter casing, and root-relative `urls.py` / `views.py` paths match identically to POSIX paths.
- Added null-safe optional chains across `triggerAtCompileUnit`, `triggerAtAssignment`, `collectClassViewEntrypointAndSource`, `registerFuncViewEntrypoint`, and `registerClassViewEntrypointsFromSym`, plus `ensureEntryPointsAndSourceScope` and `pushUniqueDjangoSource`.
- Marked all extracted URL route parameters (`new Set(targetSrcName)`) without duplicate `sourceScope` entries, and unwrapped `union` view function values.
