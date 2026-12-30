# Taint finding console and format guards / 污点结果控制台与格式化保护

## Behavior / 行为

`src/checker/taint/common-kit/taint-finding-util.ts` formats taint findings for console output. Synthetic entrypoints and UAST nodes can lack the fields normally supplied by parsers. These guards keep a finding printable when those optional fields are absent.

`src/checker/taint/common-kit/taint-finding-util.ts` 负责污点结果的控制台格式化。合成入口点及 UAST 节点可能缺少解析器通常提供的字段；这些保护确保字段缺失时仍可输出结果。

- Read the canonical `entrypoint.filePath` field. Suppress entrypoint metadata when its value is `YASA_DEFAULT`, missing, empty, or not a string. A legacy `filepath` field is not a fallback. The finding, trace, and total remain visible.
- 读取规范字段 `entrypoint.filePath`。当其为 `YASA_DEFAULT`、缺失、空字符串或非字符串时，跳过入口点元数据；不使用旧拼写 `filepath` 作为回退。结果、追踪及总数仍然输出。
- Strip `Config.maindirPrefix` only when it is a nonempty string matching the start of the path. Otherwise preserve the original path without invoking object coercion. Do not mutate the entrypoint.
- 仅当 `Config.maindirPrefix` 为非空字符串且匹配路径开头时裁剪前缀；其他情况保留原路径，不触发对象隐式转换，不修改入口点对象。
- Use `unknown` for missing location endpoints. A locationless node prints `Line unknown: ...`; a partially located node prints, for example, `Line [3, unknown]: ...`. Existing single-line and range formats are retained.
- 缺失位置端点显示为 `unknown`。无位置节点显示 `Line unknown: ...`；位置不完整时，例如显示 `Line [3, unknown]: ...`。正常单行及范围格式保持一致。
- Use a string `_prettyPrint` cache, including an empty string. Otherwise call `AstUtil.prettyPrint`. If its result is not a string, use empty code text. Raw AST JSON still falls back to cached source lines when a source file and start line are available; without them, retain the JSON text. Printer exceptions are not swallowed.
- 使用字符串类型的 `_prettyPrint` 缓存（包括空字符串），否则调用 `AstUtil.prettyPrint`。打印器返回非字符串时使用空代码文本。原始 AST JSON 在具备源文件及起始行时仍回退至源码缓存；缺少这些信息时保留 JSON 文本。不吞掉打印器异常。

## Baseline defects / 原始缺陷

The lowercase `filepath` check lets a standard `EntryPoint` with `filePath: YASA_DEFAULT` leak into console output. Calling `startsWith` on missing, null, or numeric paths throws. For a path beginning with `undefined` or `null`, those prefix values match through coercion and then throw when the old code reads the prefix's `.length`. A string-coercible object with a numeric `length` can silently remove path characters. An ordinary number prefix can also be coerced even when the visible path happens to stay unchanged.

旧代码错误检查小写 `filepath`，使规范 `EntryPoint` 的 `filePath: YASA_DEFAULT` 泄漏到控制台。缺失、空值或数字路径调用 `startsWith` 会抛出异常。前缀为 `undefined` 或 `null` 且路径以相应文本开头时，旧代码先隐式匹配，再读取前缀 `.length`，实际结果是崩溃。具有数值 `length` 且可转换为字符串的对象则可能静默删除路径字符。普通数字前缀也会被隐式转换，即使可见路径恰好没有变化。

Reading `loc.start` crashes when a synthetic node has no `loc`. A synthetic `Identifier` without a name can make the real printer return `undefined`; numeric cached text also causes the old `code.startsWith` call to throw.

合成节点缺少 `loc` 时读取 `loc.start` 会崩溃。没有名称的合成 `Identifier` 可使真实打印器返回 `undefined`；数值类型缓存也会使旧代码的 `code.startsWith` 抛出异常。

## Verification / 验证

Run the focused suite with programmatic Mocha, so loading the repository's default Mocha configuration is unnecessary:

使用程序化 Mocha 运行专项测试，无需加载仓库默认 Mocha 配置：

```sh
node -e "require('tsx/cjs'); const m = new (require('mocha'))({timeout:120000}); m.addFile('test/checker/test-taint-finding-util-guards.ts'); m.run(f => require('log4js').shutdown(() => { process.exitCode = f ? 1 : 0 }));"
npx tsc --noEmit
npx tsc -p tsconfig.change-impact.json --noEmit
npx prettier --check src/checker/taint/common-kit/taint-finding-util.ts test/checker/test-taint-finding-util-guards.ts docs/guide/taint-finding-console-and-format-guards.md
```

The suite launches real `src/main.ts` child processes with `--report <dir> --workerCount 1 --taintTraceOutputStrategy full`. A local JavaScript fixture uses harmless `readInput` and `auditSink` functions with a temporary rule configuration. The ordinary positive scan and clean control exercise the analyzer directly. Special cases use a test-only preload to alter a real finding at the console boundary; they do not claim that parsing ordinary JavaScript naturally creates every malformed runtime shape. Positive cases assert one console finding and one SARIF result, and the clean control asserts zero findings. All generated fixtures and reports are removed after the suite.

测试以 `--report <dir> --workerCount 1 --taintTraceOutputStrategy full` 启动真实 `src/main.ts` 子进程。本地 JavaScript 样例使用无害的 `readInput`、`auditSink` 函数及临时规则配置。普通阳性扫描和干净对照直接验证分析器。特殊情况通过仅用于测试的预加载脚本，在控制台输出边界修改真实结果；这不表示普通 JavaScript 解析自然生成了全部异常运行时结构。阳性场景断言控制台和 SARIF 各包含一个结果，干净对照断言零结果。测试结束后删除全部临时样例及报告。

The change is restricted to the finding utility, its new regression test, and this guide. Checker registries, rule packs, taint propagation, and report schema are outside its scope.

修改仅涉及结果工具、新增回归测试及本文档。检查器注册表、规则包、污点传播及报告格式不在本次修改范围内。
