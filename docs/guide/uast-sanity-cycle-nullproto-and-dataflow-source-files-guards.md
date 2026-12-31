# `uast-sanity` Cycle / Null-Prototype Guards & Dataflow Source Discovery Hardening

## Overview

This guide documents two parser/dataflow reliability fixes:

1. **`sanityCheck` (`src/engine/parser/uast-sanity.ts`)**:
   - Guards `typeof node === 'object'`, uses `Object.prototype.hasOwnProperty.call(node, prop)` instead of `node.hasOwnProperty(prop)` so `Object.create(null)` dictionaries or AST nodes with a `hasOwnProperty` field cannot throw `TypeError`.
   - Tracks visited object references (`Set<object>`) to avoid stack overflows on cyclic AST edges and treats `_meta` alongside `extra` as a valid metadata container.
2. **`collectProjectSourceFiles` (`src/dataflow/source-files.ts`)**:
   - Tracks visited canonical directory paths via `fs.realpathSync` so circular directory symlinks/junctions inside a target repository terminate cleanly.
   - Matches extensions case-insensitively and adds `.mjs`, `.cjs`, `.mts`, and `.cts`.
