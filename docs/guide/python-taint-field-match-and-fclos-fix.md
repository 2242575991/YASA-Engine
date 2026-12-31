# Python 污点检查器 `fregex` 正则汇聚点死分支与闭包 `getObj` 解析修复指南 / Python Taint `fregex` Sink & `getObj` Resolution Fix Guide

## 背景与问题根因 / Background & Root Causes

在 `src/checker/taint/python/python-taint-abstract-checker.ts` 中存在三处影响 Python 污点汇聚点匹配准确性与稳定性的缺陷：

1. **`checkByFieldMatch` 中 `fregex` 分支不可达且属性判定错误**：
   - 原逻辑在入口处执行 `if (typeof rule.fsig !== 'string') return false`，导致仅配置 `fregex`（未配置 `fsig`）的 `FuncCallTaintSink` 规则被直接跳过，`else` 分支永远无法触发；
   - 即便显式传入 `fsig: ""`，原 `else` 分支使用 `callFull.type === 'MemberAccess'` 检查字符串返回值 `callFull` 的 `.type` 属性（恒为 `undefined`），导致正则汇聚点完全失效。
2. **`getObj(fclos)` 在 `_this` 为空或循环引用时的漏解与栈溢出**：
   - 首分支 `typeof fclos?.sid !== 'undefined'` 未校验 `sid` 是否为字符串，遇到非字符串 `sid` 时调用 `.indexOf` 抛出 `TypeError`；
   - 当 `fclos.qid` 为 `null`（非字符串）且 `fclos._this` 为 `undefined` 时，`!(fclos === fclos?._this)` 为真并递归调用 `getObj(undefined)` 返回 `undefined`，导致末尾的 `typeof fclos?.sid === 'string'` 回退分支变成死代码；
   - 当绑定方法包装器在 `_this` 链上出现双向/多跳环路时，原递归无访问集合保护，会触发 `RangeError: Maximum call stack size exceeded`。
3. **`findArgsAndAddNewFinding` 中 `fregex` 规则名格式化为 `"undefined"`**：
   - `let ruleName = rule.fsig` 在仅设置 `rule.fregex` 时会将汇聚点名称拼接为 `"undefined\nSINK Attribute: ..."`。

## 修复内容 / What Changed

- **`checkByFieldMatch`**：允许 `hasFsig` 或 `hasFregex` 任一成立的合法规则进入匹配；对 `fregex` 规则检查真实的成员调用形态（`node?.callee?.type === 'MemberAccess'`、`fclos?.type === 'MemberAccess'` 或点分限定名），并对 `fclos.qid`、`callFull` 及去括号归一化签名执行 `matchRegex`。
- **`getObj(fclos, visited)`**：增加 `Set` 环路保护与严格字符串类型判断；仅在 `fclos._this` 为非自身对象时委托查询，且当 `_this` 未产出有效限定名时正常回退到 `fclos.sid`。
- **`findArgsAndAddNewFinding`**：`ruleName` 按 `rule.fsig -> rule.fregex -> 'FuncCallTaintSink'` 顺序取值，消除 `"undefined"` 污染。

## 验证命令 / Verification

```bash
npx tsc --noEmit
npx tsc -p tsconfig.change-impact.json --noEmit
npx mocha -r tsx/cjs test/python/test-python-taint-field-match-and-fclos.ts
npx prettier --check src/checker/taint/python/python-taint-abstract-checker.ts test/python/test-python-taint-field-match-and-fclos.ts docs/guide/python-taint-field-match-and-fclos-fix.md
```
