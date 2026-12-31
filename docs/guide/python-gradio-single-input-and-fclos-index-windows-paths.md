# Python Gradio Single-Component Inputs & `fclos` Index Windows/`fdef` Guards

## Overview

This guide documents two Python analysis fixes across `gradio-call-model.ts` and `python-entrypoint.ts`:

1. **Single-Component Gradio Inputs & Event Methods (`gradio-call-model.ts`)**:
   - In Gradio applications, `btn.click(fn, inputs=textbox, outputs=out)` frequently passes a single Gradio component directly rather than a list (`[textbox]`). `extractListElements` now wraps single Gradio component values as `[listValue]` and supports numeric `Map` keys.
   - Prevents positional fallback onto `argvalues[1]` when an explicit `inputs=` keyword argument is supplied, and recognizes `release`, `blur`, `focus`, `clear`, and `load` Gradio event bindings.
2. **Windows Path Normalization & `ast.fdef` Indexing (`python-entrypoint.ts`)**:
   - `buildFclosIndex` falls back to `fclos.ast.fdef` when `fclos.ast.node` is unset and normalizes mixed Windows/POSIX relative paths (`'/\\pkg\\views.py'` -> `'/pkg/views.py'`) symmetrically with `lookupFclos`.
   - `getSourceNameList` filters out empty or non-string `source.path` entries.
