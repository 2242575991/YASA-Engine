# Java/Spring RuleConfig alias compatibility / Java/Spring 规则配置别名兼容

## Root cause / 根因

At upstream commit `eb812a9abfc8faf6fdb41627f3519aa7ce126201`, the official
`resource/example-rule-config/rule_config_java.json` selects
`taint_flow_java_input` and `taint_flow_spring_input`. The latter is unregistered.
The actual Spring-only implementation is `java-taint-checker.ts`, registered as
`taint_flow_java_input_inner`; `taint_flow_spring` and
`spring-default-taint-checker.ts` are also absent from this base. The default Java
checker already loads the example through `taint_flow_java_input`, but the inner
checker compares its own ID literally and consequently receives no example sinks.
Selecting either Spring spelling on the CLI also selects no taint checker.

在上述上游提交中，官方 Java 示例使用 `taint_flow_java_input` 和
`taint_flow_spring_input`，后者未注册。实际负责 Spring 注解入口的实现是
`java-taint-checker.ts`，注册 ID 为 `taint_flow_java_input_inner`；该基线也没有
`taint_flow_spring` 注册项或 `spring-default-taint-checker.ts` 文件。默认 Java
checker 可通过第一个 ID 加载示例，但 inner checker 按自身 ID 精确匹配时得不到任何
sink 规则。CLI 直接选择任一 Spring 拼写，同样不会加载污点 checker。

## Fix / 修复

The shared `resolveCheckerIdAlias` function resolves exactly
`taint_flow_spring` and `taint_flow_spring_input` to
`taint_flow_java_input_inner`. Rule loading resolves both the checker ID and each
RuleConfig selector, accepting scalar and array selectors. An array uses `some`,
so one block is merged once even when it contains several aliases or repeated IDs;
distinct matching blocks still merge in configuration order.

Checker selection resolves aliases before its existing deduplication for both
explicit CLI IDs and checker packs. All spellings therefore instantiate one real
checker, retaining its existing runtime ID for checkpoints and Java finding
processing. The default Java ID and unrelated IDs retain their existing meanings.
The checker registry, checker packs, and official example remain byte-for-byte
unchanged. This fix focuses on rule loading and selection rather than changing
analyzer execution semantics.

共享函数只将上述两种 Spring 别名映射到实际注册的 inner checker。规则加载时，同时
解析 checker 自身 ID 与配置中的选择器，兼容字符串和数组。数组使用 `some` 判定，
同一配置块含多个别名或重复 ID 时也只合并一次；不同匹配块仍按原顺序合并。CLI
和 checker pack 在原有去重逻辑之前解析别名，最终只创建一个真实 checker，并保留
现有运行时 ID，供检查点和 Java finding 处理使用。默认 Java ID 与无关 ID 的含义
保持原样；注册表、checker pack、官方示例均保持原始字节。本次改动集中于规则加载
与 checker 选择。

## CLI evidence / CLI 实测证据

Windows Node `v26.13.1`, programmatic Mocha, the real `src/main.ts`,
`JavaAnalyzer`, `--workerCount 1`, and a separate `--report` directory per scan
were used. The regression creates an annotated Java controller with an unsafe
parameter-to-`SinkUtil.sink(input)` call on line 7 and a constant-only control on
line 11. It executes full analysis; `--dumpEntrypoint` is intentionally omitted
because upstream treats that option as collection-only.

以下证据来自真实 CLI 子进程。用例自动创建带 Spring 注解的 Java controller：第 7
行将入口参数传入 sink，第 11 行只传常量。每次扫描使用独立报告目录和单 worker。
测试执行完整符号解释；不使用会跳过符号解释的 `--dumpEntrypoint`。

| Selection / 选择方式                           | RuleConfig / 规则配置                                | Base / 修复前        | Fixed / 修复后       |
| ---------------------------------------------- | ---------------------------------------------------- | -------------------- | -------------------- |
| `--checkerIds taint_flow_java_input_inner`     | Untouched official / 官方原件                        | 0, no SARIF / 无报告 | 1 SARIF result       |
| `--checkerIds taint_flow_spring`               | Untouched official / 官方原件                        | 0, no SARIF / 无报告 | 1 SARIF result       |
| `--checkerIds taint_flow_spring_input`         | Untouched official / 官方原件                        | 0, no SARIF / 无报告 | 1 SARIF result       |
| All three IDs / 三种 ID 同时选择               | Untouched official / 官方原件                        | 0, no SARIF / 无报告 | 1 SARIF result       |
| `--checkerPackIds taint-flow-java-inner`       | Untouched official / 官方原件                        | 0, no SARIF / 无报告 | 1 SARIF result       |
| `--checkerIds taint_flow_java_input,callgraph` | Untouched official / 官方原件                        | 1 SARIF result       | 1 SARIF result       |
| Registered inner ID / 注册 inner ID            | Temporary canonical-only copy / 仅规范 ID 的临时副本 | 1 SARIF result       | 1 SARIF result       |
| Spring + inner IDs / Spring 与 inner 同选      | Temporary mixed-ID copy / 多别名临时副本             | 1 SARIF result       | 1 SARIF result       |
| Registered inner ID / 注册 inner ID            | Temporary unrelated-ID copy / 无关 ID 临时副本       | 0, no SARIF / 无报告 | 0, no SARIF / 无报告 |

Every positive case asserts one result for `unsafe`, sink attribute
`JavaCommandExec`, a sink at line 7, and a real SARIF thread flow from the parameter
on line 6 to the sink on line 7. The constant-only endpoint emits no finding.
The baseline's missing report is recorded as absent, not represented as a
fabricated empty SARIF document. The suite also checks scalar/array selectors,
rule ordering, source and entrypoint loading, pack alias resolution, duplicate
registration, exact ID matching, and unchanged official configuration bytes.

所有阳性扫描均验证：只有 `unsafe` 一条 finding，sink 属性为 `JavaCommandExec`，
sink 位置为第 7 行，SARIF thread flow 从第 6 行参数开始并在第 7 行结束；常量入口
不报警。修复前未生成报告的情况明确记录为“无报告”，不伪造空 SARIF。单测还覆盖
字符串/数组、规则顺序、source 与 entrypoint 加载、pack 别名、去重和精确匹配。

## Reproduction / 复现

Run from the repository root with installed dependencies. The dedicated suite
creates and removes its own fixtures; it needs no external Java project or JVM.
For an existing annotated Java project, the equivalent scan is:

在仓库根目录安装依赖后执行。回归套件自动创建、清理输入，无需外部 Java 项目或
JVM；对已有 Spring Java 项目可直接使用下面的 CLI 命令：

```powershell
node --require tsx/cjs src/main.ts --sourcePath <java-project> --analyzer JavaAnalyzer --checkerIds taint_flow_spring --ruleConfigFile resource/example-rule-config/rule_config_java.json --report report/spring-alias --workerCount 1

node --require tsx/cjs -e "const Mocha = require('mocha'); const m = new Mocha({timeout:120000}); m.addFile('test/java/test-spring-ruleconfig-alias.ts'); const r = m.run(f => { console.log(JSON.stringify(r.stats)); process.exitCode = f ? 1 : 0; });"

npx tsc --noEmit
npx tsc -p tsconfig.change-impact.json --noEmit
npx prettier --check src/checker/common/checker-id.ts test/java/test-spring-ruleconfig-alias.ts docs/guide/spring-ruleconfig-alias-fix.md
```

The identical 27-test suite ran first with all production files at the exact
base bytes: **10 passed, 17 failed**. With the fix: **27 passed, 0 failed**,
including all nine real CLI subprocess scans. To reproduce the failing run in
an expendable checkout of the base, copy only the new regression file into it;
leave all production and resource files at the base revision, then run the same
programmatic Mocha command.

相同的 27 项测试首先在生产源码完全保持上述基线字节的状态下执行，结果为
**10 通过、17 失败**；修复后 **27 项全部通过**，含 9 次真实 CLI 扫描。复现失败时，
在可丢弃的基线检出目录仅加入本回归文件，保持生产源码和资源文件为基线版本，再
执行同一条 programmatic Mocha 命令。

## Existing-suite equivalence / 既有套件基线等价性

Each of 39 existing test files ran in its own process before and after the fix,
using the same programmatic Mocha API. Results were **395 passes and the same
28 failure records (including one failing hook)** on both versions. There are zero new failures;
these measurements do not claim the upstream suite is entirely green.

39 个既有测试文件在修复前后逐文件独立进程执行。两次均为 **395 通过、28 条失败
记录（含一条 hook 失败）**，失败用例名称逐项一致，没有新增失败；这不表示上游套件本身全绿。

| Group / 分组                                      | Files / 文件 | Base passes/failures / 基线通过/失败 | Fixed passes/failures / 修复后通过/失败 |
| ------------------------------------------------- | ------------ | ------------------------------------ | --------------------------------------- |
| Call arguments / 调用参数                         | 3            | 116 / 0                              | 116 / 0                                 |
| Entrypoint lifecycle and CLI / 入口生命周期与 CLI | 9            | 76 / 0                               | 76 / 0                                  |
| Java units / Java 单测                            | 8            | 31 / 6                               | 31 / 6                                  |
| JavaScript units / JavaScript 单测                | 3            | 28 / 1                               | 28 / 1                                  |
| Rule handling / 规则处理                          | 15           | 144 / 16                             | 144 / 16                                |
| Change impact / 变更影响                          | 1            | 0 / 5                                | 0 / 5                                   |

The unchanged failures are in `java-custom-entrypoint-matches.test.ts` (1),
`test-java-map-builtins.ts` (5), `test-tsconfig-alias-resolver.ts` (1),
`test-go-dynamic-key-taint.ts` (4), `test-go-json-unmarshal-field-taint.ts` (8),
`test-go-short-var-callback-taint.ts` (2), `test-taint-trace-boundary.ts` (1),
`test-taint-trace-bridge.ts` (1), and `impact-lookup.test.ts` (5).

To rerun any existing file in isolation, substitute its repository-relative path:

以上失败分布保持一致。逐文件复现时，将下面的路径替换为相应测试路径：

```powershell
node --require tsx/cjs -e "const Mocha = require('mocha'); const m = new Mocha({timeout:20000}); m.addFile(process.argv[1]); m.run(f => { process.exitCode = f ? 1 : 0; });" test/callargs/test-callargs.ts
```
