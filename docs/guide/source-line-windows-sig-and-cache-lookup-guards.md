# `source-line` Windows Copy-Tag Signatures, Cross-Platform Cache Lookup, and Null `loc` Guards

## Overview

This change fixes Windows path parsing and AST parent traversal bugs in `src/engine/analyzer/common/source-line.ts`:

1. **Windows Basename Extraction in `addSrcLineInfo`**:
   - Extracts clean file stems across both `/` and `\` directory separators (`Math.max(lastIndexOf('/'), lastIndexOf('\\'))`) and only strips `.` extensions after the final directory separator (fixing `(lastIndexOf('/') || 0)` returning `-1` on Windows paths and substring index reversal on dotted parent directories).
2. **Cross-Platform `sourceCodeCache` Fallback Lookup**:
   - Normalizes `/` vs `\` separators and Windows drive-letter casing when resolving cached source lines in `getCodeBySourceFile`, `getCodeByLocation`, and `formatSingleTrace`.
3. **Null-Safe `formatSingleTrace` & `formatTraces`**:
   - Guards `fnode.loc?.sourcefile` when walking ancestor AST nodes without `loc`, guards nullish `node` in `addSrcLineInfo`, and handles nullish/empty `trace` arrays cleanly in `formatTraces`.
