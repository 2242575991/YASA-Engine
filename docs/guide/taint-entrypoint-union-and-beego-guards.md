# 路由入口 Union 展开崩溃与 Beego 控制器 QID 污染防护修复指南 / Route Entrypoint Union Flattening & Beego Controller Guard Fix Guide

## 背景与问题根因 / Background & Root Causes

在路由入口自动采集公共模块 `src/checker/taint/common-kit/taint-entrypoint-util.ts` 与 Go Beego 采集器 `src/checker/taint/go/beego-entrypoint-collect-checker.ts` 中存在以下运行时崩溃与误污染问题：

1. **`flattenUnionValues` 遇到条件空分支或循环并集时崩溃**：
   - 当路由注册参数来自条件表达式或未解析符号（含 `UndefinedValue` `vtype: 'undefine'`、`uninitialized`、`BVT`、`scope`）时，原 `default` 分支直接抛出 `Error: flattenUnionValues: Unknown type undefine` 中断整次分析；
   - 当 `UnionValue.value` 为 `Set` / 对象映射或含循环并集引用时，原实现会抛出 `TypeError` 或 `RangeError: Maximum call stack size exceeded`。
2. **`BeegoEntrypointCollectChecker` 将 `undefined` 与空串 `""` 写入全局 `controllerQids` 导致跨对象误污染**：
   - 原代码在 `CtrlGet`、`Router`、`AutoRouter`、`ErrorController` 等分支执行 `controllerQids.add(boundMethodVal._this?._qid)` 或 `controllerQids.add(controllerVal._this?._qid ?? '')`；
   - 一旦某个控制器的 `_this?._qid` 缺失，`controllerQids` 集合中就会存入 `undefined` 或 `""`，导致后续代码中**任何 `_qid` 为 `undefined` 或 `""` 的普通结构体访问 `.Ctx` / `.GetString` 都被误判为 Beego Controller 污点源**；且 `main` 结束后未清理 `controllerQids`。
3. **三参 `Router` 字符串盲截断与空属性访问崩溃**：
   - `stringVal.value.slice(1, -1)` 假设字符串一定带首尾引号；当 UAST 已解引号（如 `"post:Login"`）时会误截断为 `"ost:Logi"` 导致路由丢失；
   - `handleAutoControllerArgVal` / `handleErrorControllerArgVal` 对 `v.value` 为空的符号直接调用 `Object.entries(v.value)` 抛出 `TypeError`；
   - `triggerAtAssignment` 对所有普通变量赋值（如 `x := 1`，`left.object` 为 `undefined`）无条件调用 `analyzer.processInstruction(scope, left.object, state)`。

## 修复内容 / What Changed

- **`taint-entrypoint-util.ts`**：为 `flattenUnionValues` 增加环路访问集合、多形态容器展开与非具体值分支（`undefine`/`uninitialized`/`unknown`/`BVT`/`scope`）安全忽略；为 `processEntryPointAndTaintSource` 增加 `analyzer.entryPoints` 初始化与抗循环引用、同位置多闭包区分的去重键。
- **`beego-entrypoint-collect-checker.ts`**：通过 `registerControllerQid` / `isRegisteredControllerQid` 严格禁止 `undefined` 与空串进入 `controllerQids`，并在 `main` 结束时同步清空；修复 `unquoteGoStringLiteral`、空符号 `Object.entries` 保护、`triggerAtAssignment` 前置属性过滤与多处可选链防护。

## 验证命令 / Verification

```bash
npx tsc --noEmit
npx tsc -p tsconfig.change-impact.json --noEmit
npx mocha -r tsx/cjs test/go/test-taint-entrypoint-union-and-beego-guards.ts
npx prettier --check src/checker/taint/common-kit/taint-entrypoint-util.ts src/checker/taint/go/beego-entrypoint-collect-checker.ts test/go/test-taint-entrypoint-union-and-beego-guards.ts docs/guide/taint-entrypoint-union-and-beego-guards.md
```
