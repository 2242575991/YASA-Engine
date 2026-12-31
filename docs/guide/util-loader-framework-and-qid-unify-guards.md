# Loader, FrameworkUtil, and QidUnifyUtil Cross-Platform & Detection Guards

## Background

1. **Windows backslash & extensionless module errors in `src/util/loader.ts`**:
   - `filepath.substring(0, filepath.lastIndexOf('.')).split('/')` failed to split Windows `\` segments, truncated extensionless paths (`lastIndexOf('.') === -1`) to `''`, and stripped parent directory suffixes when a parent folder contained a dot (`api/v1.0/account.ts`).
2. **Gradle Kotlin DSL & standard `"egg"` dependency misses in `src/util/framework-util.ts`**:
   - `detectAnalyzer` only globbed `**/pom.xml` and `**/build.gradle`, missing `**/build.gradle.kts` Spring Boot projects.
   - `EggAnalyzer` detection only checked substring matches for `egg-bin`, `chair`, or `eggjs`, missing projects declaring `"egg"` or `"@eggjs/tegg"` in `package.json`, and did not accept common aliases (`go`, `ts`, `typescript`).
3. **Windows paths & single-occurrence `.replace` in `src/util/qid-unify-util.ts`**:
   - `removePath()` only handled POSIX `/`, and `removeChair()`, `removeGlobal()`, and `removeSyslibFrom()` used single-occurrence string replacements instead of global regexes.

## Changes

- Updated `loader.ts` to split on `/[\\/]/`, strip extensions only on the final path segment when `lastDot > 0`, and normalize/guard `getPackageNameProperties`.
- Extended `framework-util.ts` to scan `**/build.gradle.kts`, parse `package.json` dependency keys for `egg` / `@eggjs/*`, and normalize language aliases.
- Updated `qid-unify-util.ts` to normalize Windows paths/drives in `removePath()` and apply global prefix replacements in `removeChair()`, `removeGlobal()`, and `removeSyslibFrom()`.
