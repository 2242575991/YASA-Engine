# PHP Framework Entrypoint Collectors Visibility, Namespaced Inheritance, and Path Guards

## Overview

This change hardens YASA's four PHP framework entrypoint collectors (`sparta-default-entrypoint.ts`, `soa-service-entrypoint.ts`, `custom-mvc-controller-entrypoint.ts`, and `custom-databucket-entrypoint.ts`):

1. **Non-Public / Abstract & DI Singleton Filtering**:
   - Filters out `private`, `protected`, and `abstract` methods plus `getInstance` / `setInstance` singleton helpers in `isActionMethod` and `isServiceMethod` (bringing Sparta and SOA collectors into parity with MVC/DataBucket collectors).
   - Skips `Controller` / `BaseController` in `findSpartaEntryPoints` and `Service` / `BaseService` in `findSoaServiceEntryPoints`, and attaches `entryPointSymVal` / `scopeVal` on Sparta entrypoints when `classVal.value[methodName]` is populated.
2. **Namespaced & Case-Insensitive PHP Inheritance**:
   - Strips PHP namespace prefixes (e.g. `\App\Http\BaseController` -> `BaseController`) in `buildClassInheritanceMap` and resolves PHP class inheritance case-insensitively across all four collectors.
3. **Cross-Platform Relative Path Normalization**:
   - Normalizes Windows `/\` prefixes returned by `extractRelativePath(filename, dir)` to clean `/`-separated relative paths and guards nullish `analyzer` / `funcDef` arguments.
