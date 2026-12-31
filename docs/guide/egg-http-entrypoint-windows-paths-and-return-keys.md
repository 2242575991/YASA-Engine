# Egg.js HTTP Entrypoint Collector Windows Path, `StringLiteral`, and Return-Key Fixes

## Overview

This change fixes multiple cross-platform and AST-shape bugs in `src/engine/analyzer/javascript/egg/entrypoint-collector/egg-http.ts`:

1. **Consistent Early-Exit Return Keys**:
   - Returns `{ selfCollectEntryPoints, selfCollectTaintSource, entryPoints, TaintSource }` on empty-router early exits so callers destructuring `selfCollectEntryPoints` / `selfCollectTaintSource` always receive arrays instead of `undefined`.
2. **Windows Backslash, Dotted Parent Directory & Kebab-Case Controller Support**:
   - Normalizes Windows backslashes (`\`) to `/` before `/app/public` exclusion, `/app/` relative path slicing, and controller path matching.
   - Strips only the final filename extension (`replace(/\.[^./]+$/, '')`) rather than `split('.').slice(0, -1).join('')` (preserving parent directory names containing dots), and camelizes both `snake_case` and `kebab-case` controller filenames.
3. **`StringLiteral` Route Targets & Anonymous Assigned Controller Methods**:
   - Supports both `Literal` and `StringLiteral` route action strings (e.g. `router.post('/api/user', 'controller.userProfile.save')`) and extracts `paramList` taint sources for `exports.save = async function(ctx) {}` controller assignments.
