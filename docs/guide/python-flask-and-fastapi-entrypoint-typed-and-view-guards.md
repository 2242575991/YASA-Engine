# Python Flask and FastAPI Entrypoint Collectors Typed Instances, `ScopedStatement` Views, and Path Guards

## Overview

This change fixes missed route/view entrypoints and cross-platform path extraction bugs in `src/engine/analyzer/python/flask/entrypoint-collector/flask-default-entrypoint.ts` and `src/engine/analyzer/python/fastapi/entrypoint-collector/fastapi-entrypoint.ts`:

1. **`flask-default-entrypoint.ts`**:
   - Recognizes `@app.head(...)` / `@app.options(...)` route decorators, `StringLiteral` `@app.patch('/...')` arguments, and call-form `@app.before_request()` lifecycle hooks.
   - Resolves qualified `MemberAccess` class-view supers (e.g. `flask_restx.Resource`, `views.MethodView`) and unwraps `ScopedStatement` `ClassDefinition.body` containers (`classNode.body.body`).
2. **`fastapi-entrypoint.ts`**:
   - Recognizes PEP 526 type-annotated `app: FastAPI = FastAPI()` / `router: APIRouter = APIRouter()` (`VariableDeclaration` with `init`), `@app.api_route(...)` decorators, `StringLiteral` import sources, and routes registered inside `create_app()` factory functions.
   - Uses `extractRelativePath(filename, dir)` directly so mixed `/` and `\` separators on Windows still produce project-relative `filePath` values, and reads `config.entryPointAndSourceAtSameTime` dynamically at call time.
