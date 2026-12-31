# `EggInitializer` & `SpringInitializer` Defensive Initialization Guards

## Overview

This guide covers runtime initialization fixes in `egg-initializer.ts` and `spring-initializer.ts`:

1. **`EggInitializer` (`src/engine/analyzer/javascript/egg/egg-initializer.ts`)**:
   - Re-reads `topScope.value.app` after calling `EggInitializer.initGlobalScope(topScope)` inside `assignConfig` so `app.value.config = config` no longer throws `TypeError` when `app` was not pre-populated.
   - Assigns `ast.fdef` on `initLeoric` stub classes (`MysqlDriver`, `Bone`, `SequelizeBone`) without clobbering the `Unit.ast` `ASTBinding` wrapper, and guards nullish `scope.value` entries in `resetInitVariables`.
2. **`SpringInitializer` (`src/engine/analyzer/java/spring/spring-initializer.ts`)**:
   - Uses `continue` instead of `return` when `parser.parseStringPromise(xmlFile.content)` resolves to `null` (for example on comment-only XML files containing `<bean` text), preventing early termination of multi-file XML bean discovery, and skips empty bean/reference IDs.
