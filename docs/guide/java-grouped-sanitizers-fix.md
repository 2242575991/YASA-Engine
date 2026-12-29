# Java grouped sanitizer loading / Java 分组净化规则加载修复

## English

### Reproducible upstream failure

On upstream commit `eb812a9abfc8faf6fdb41627f3519aa7ce126201`, both
`JavaAnalyzer` and `SpringAnalyzer` fail during symbolic interpretation when a
RuleConfig contains a grouped sanitizer object and the project has an entrypoint:

```text
TypeError: ruleConfig.sanitizers is not iterable
    at JavaAnalyzer.loadAllSanitizer (.../java-analyzer.ts:4479:42)
```

The child process returns `20` (`ErrorCode.engine_failure`). Java prints the
TypeError directly; Spring wraps it as `Analysis finalization failed` and retains
the original TypeError and loader stack in its error log.

The failure is in `JavaAnalyzer.loadAllSanitizer`, inherited by SpringAnalyzer.
This method builds the source/sink/sanitizer lists used by Java pruning. It
iterated `ruleConfig.sanitizers` as an array, although the shared
`SanitizerChecker.loadAndStoreAllSanitizersFromRule` also accepts objects keyed
by sanitizer type. This is an analyzer compatibility bug; changing checker IDs
or checker registry files does not fix it.

The regression suite exports the exact original `src`, `resource`, `package.json`,
and `tsconfig.json` using `git archive`. It runs the original unit harness and real
`src/main.ts` CLI inside that snapshot, beneath the current worktree's `report/`
directory. It never checks out, resets, or edits a different worktree. The archived
analyzer is compared byte for byte with `git show` before testing. Installed
dependencies are reused through a temporary link, which is removed before cleanup.
The referenced Git commit, `git`, and `tar` must be available to run these checks.

### Accepted formats and compatibility

The legacy flat form remains supported:

```json
{
  "sanitizers": [
    {
      "id": "CLEAN",
      "sanitizerType": "FunctionCallSanitizer",
      "sanitizerScenario": "SANITIZER.CALLSTACK_HAS_FUNCTIONCALL",
      "fsig": "Cleaner.clean"
    }
  ]
}
```

The equivalent grouped form no longer crashes:

```json
{
  "sanitizers": {
    "FunctionCallSanitizer": [
      {
        "id": "CLEAN",
        "sanitizerScenario": "SANITIZER.CALLSTACK_HAS_FUNCTIONCALL",
        "fsig": "Cleaner.clean"
      }
    ],
    "BinaryOperationSanitizer": [
      {
        "id": "COMPARE",
        "sanitizerScenario": "SANITIZER.VALIDATE_BY_BINARYOPERATION",
        "operator": "==",
        "targetValue": "allowed"
      }
    ]
  }
}
```

These snippets show a section of a rule. A complete RuleConfig is an array of
rule objects, with the usual `checkerIds`, sources, and sinks.

- A group key supplies the sanitizer type and overrides a conflicting record
  type, matching the shared loader's convention.
- `FunctionCallSanitizer` and the `FuncCallSanitizer` spelling enter the Java
  function-call pruning list. Flat records using the alias are also classified
  as function calls.
- Binary and unknown sanitizer groups stay in the other-sanitizer list, retaining
  Java's conservative pruning behavior.
- Rule order, record order within each partition, duplicate IDs, and existing
  record fields are preserved. Grouped records and normalized aliases are copied;
  unchanged legacy flat records keep their identity. Caller-owned objects,
  including frozen objects, are not written to.
- Missing sections, primitive sections, non-array groups, and non-object members
  are ignored by this loader. This does not introduce general RuleConfig schema
  validation or change the shared checker's handling of malformed rules.

Alias acceptance here concerns Java's pruning loader. Runtime sanitizer tag
matching for the `FuncCallSanitizer` alias is handled by the independent shared
sanitizer-checker alias fix (PR68). This patch composes with that fix and does not
modify its file or duplicate its registration logic. The alias-only CLI regression
asserts successful scanning and retained sink findings; it does not claim that
unmodified upstream shared alias matching is repaired by this patch.
Two additional isolated CLI scans with PR68's shared checker and this analyzer
fix verify canonical alias tags for Java and Spring, with the raw sink untagged.

### Regression checks

Run from the repository root after installing the existing dependencies:

```sh
npx tsc --noEmit
npx tsc -p tsconfig.change-impact.json --noEmit
node --require tsx/cjs -e "const Mocha=require('mocha');const mocha=new Mocha({timeout:180000});mocha.addFile('test/java/test-java-grouped-sanitizers.ts');mocha.run(failures=>{process.exitCode=failures?1:0});"
npx prettier --check test/java/test-java-grouped-sanitizers.ts docs/guide/java-grouped-sanitizers-fix.md
```

Check the exact edited method as an isolated formatting fragment:

```sh
node -e "const fs=require('node:fs');const source=fs.readFileSync('src/engine/analyzer/java/common/java-analyzer.ts','utf8');const start=source.indexOf('  loadAllSanitizer() {');const end=source.indexOf('\n  }',start)+4;fs.mkdirSync('report',{recursive:true});fs.writeFileSync('report/java-grouped-loader-format.ts','class JavaAnalyzer {\n'+source.slice(start,end)+'\n}\n');"
npx prettier --check report/java-grouped-loader-format.ts
```

On Windows, `npx.cmd` can be used when PowerShell blocks `npx.ps1`.

The 36 loader checks cover both analyzers, both formats, alias classification,
mixed rules, binary and unknown groups, ordering, invalid members, inherited
properties, independent results, and frozen inputs. Before the fix, these checks
produce **8 passing / 28 failing** on the original implementation.
After the fix, all **47 tests pass**.

The 11 integration checks include the original unit harness and **14 real CLI
scans**. Every scan uses `--report <isolated-directory>` and `--workerCount 1`.
For both analyzers, original flat scans succeed and original grouped scans exit
with code 20 and the exact TypeError in their output or isolated error logs.
Fixed canonical grouped scans match flat
scans in nonempty findings, sanitizer tags, sink locations, and trace steps. An
unmodified raw input has no sanitizer tag; the call following `Cleaner.clean`
carries the `CLEAN` tag. YASA reports tagged findings with sanitizer metadata;
these tests do not treat a sanitizer tag as automatic finding suppression.

The existing analyzer file contains formatting issues outside this method on the
base commit. A whole-file Prettier check still reports those existing issues;
range formatting expands to the containing class and would rewrite thousands of
unrelated lines. The fragment check above verifies the exact edited method while
the new test and this guide are checked in full. Neither checker registry nor any
rule resource needs to change.

## 中文

### 问题与定位

在上游基线 `eb812a9abfc8faf6fdb41627f3519aa7ce126201` 上，只要项目存在入口，
向 JavaAnalyzer 或 SpringAnalyzer 提供对象分组形式的 `sanitizers`，就会在符号解释
阶段抛出 `TypeError: ruleConfig.sanitizers is not iterable`，真实 CLI 子进程退出码为 20
（`ErrorCode.engine_failure`）。Java 直接输出该异常；Spring 将其包装为
`Analysis finalization failed`，原始异常与加载器堆栈保留在独立错误日志中。

根因位于 `java-analyzer.ts` 的 `loadAllSanitizer`，SpringAnalyzer 继承同一实现。
该方法为 Java 剪枝收集规则，却只按数组遍历净化器；共享 SanitizerChecker 已支持
以类型为键的分组对象。修复只调整此处的读取与分类，不涉及检查器注册表、checker ID
别名或规则资源。

### 修复后的行为与边界

上方英文示例中的旧数组和规范分组对象均可使用。分组键决定净化器类型，优先于记录
内部可能冲突的 `sanitizerType`。`FunctionCallSanitizer` 与 `FuncCallSanitizer`
进入函数调用剪枝列表；`BinaryOperationSanitizer` 和未知类型进入其他净化器列表，
保留保守剪枝逻辑。不同规则可混用两种格式，记录顺序、重复 ID 和既有字段不会丢失。

分组记录及需要规范化的别名记录通过复制生成，不向调用方规则对象写入字段，冻结对象
也能正常读取。原有规范数组记录保持对象身份。当前方法会跳过空值、基本类型、非数组
分组和无效成员；这不是对共享规则解析器的全面容错或 schema 校验改造。

这里对 `FuncCallSanitizer` 的支持指 Java 剪枝加载与分类。共享检查器在运行时为该
别名生成净化标签的兼容修复属于独立 PR68。本补丁不修改 PR68 的文件，能够与其组合。
仅包含别名的 CLI 用例验证扫描成功且污点 sink 不被丢弃，不将共享别名标签匹配问题
误报为本补丁已经独立修复。
另在隔离快照中组合 PR68 的共享检查器与本修复，额外完成 Java 和 Spring 两次 CLI
验证：别名生成规范类型的净化标签，原始输入对应的 sink 保持无标签。

### 验证方法

运行上方命令执行两项 TypeScript 检查、程序化 Mocha 和 Prettier。36 项加载器用例
在修复前为 **8 项通过、28 项失败**，覆盖 Java 和 Spring、旧数组、规范分组、别名、
二元运算、未知分组、顺序、无效成员、继承属性、重复加载及冻结输入。
修复后总计 **47 项测试全部通过**。

另有 11 项集成检查，包含基线单元复现和 **14 次真实 CLI 扫描**。测试通过
`git archive` 在当前工作树的 `report/` 下展开精确基线，逐字节核验分析器源码，
借用依赖链接，并在结束时先移除链接再清理临时目录；不操作其他工作树。两种分析器
都验证基线数组正常、基线分组精确崩溃，以及修复后的数组和分组在非空报告、sink
位置、净化标签及传播路径上的一致性。原始输入没有净化标签，`Cleaner.clean` 之后
的调用带有 `CLEAN` 标签。报告保留带标签的 finding，不将其误认为自动抑制漏洞报告。

基线分析器文件在本方法之外已有格式问题，整文件 Prettier 检查仍会报告这些既有问题；
范围格式化会扩展到整个类并改写数千行无关代码。因此对新增测试和文档执行完整检查，
通过上方提取命令逐字复制修改方法并单独检查，保持功能补丁精简。
