# GoExternalReturnModelResolver Pointer-Receiver QID Normalization & Resource Fallback

## Summary

1. **Pointer-Receiver QID Normalization (`normalizeKey`)**:
   - Unwraps Go pointer-receiver notations (`(*net/http.Client).Do`, `net/http.(*Client).Do`, `*http.Client.Do`, `(http.Client).Do`) so pointer-receiver method closures and call sites match canonical entries in `resource/golang/external-return-models.json`.
2. **Package-Relative Model Loading Fallback**:
   - Adds a `__dirname`-relative fallback path (`../../../../../resource/golang/external-return-models.json`) guarded by `fs.existsSync` and `try/catch` so `new GoExternalReturnModelResolver()` succeeds regardless of process CWD.
3. **Nullish `CallExpression` Guards**:
   - Guards nullish `node` and `prettyPrintAST` return values in `findForCallNode`, `formatCallQid`, `getCallNodeCandidates`, and `renderCallNamePath`.
