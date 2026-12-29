# Python try/except lexical bindings / Python 异常分支词法绑定

## English

`PythonAnalyzer.processTryStatement` must preserve the possible values of a
variable after every alternative handler. Python `try`, `except`, `else`, and
`finally` do not introduce a new lexical scope for ordinary assignments.

Before this fix, the analyzer lost assignments first made inside a handler,
retained only the last handler's writes, and failed to join writes to ancestor
scopes. These errors could hide a tainted argument at a subsequent sink:

```python
import os


def run(taint_src):
    cmd = "safe"
    try:
        port = int(taint_src)
    except KeyError:
        cmd = taint_src
    except ValueError:
        cmd = "safe"
    os.system(cmd)
```

With a `TaintSource` for `taint_src` and an `os.system` sink, the first handler
must remain visible even though the second assigns a constant. A variable first
introduced inside a handler must also remain available after the `try` statement.
Assignments inside a nested loop can update a variable in an ancestor scope;
snapshotting only the immediate `scope.value` misses those writes.

### Binding joins

The method snapshots binding references in the current scope and its ancestors,
including the nearest function closure or module boundary. Each handler starts
from the same post-`try` snapshot. The successful path executes `orelse`, when
present, before its bindings are joined with the handler outcomes.

A fresh temporary scope isolates each handler's exception target. Parameters may
be an array, a single UAST node, or absent. Both identifier targets and the
`VariableDeclaration(id=Literal("err"))` shape emitted by `uast4py` are supported;
unnamed `Literal(null)` placeholders are ignored. The target is never promoted
to the enclosing scope. Ordinary bindings are promoted to their definition
scope, and ancestor writes are joined in that same scope.

Joins deduplicate identical references and flatten overlapping alternative
unions while preserving tuple values. `finally` executes after the join, so a
constant or sanitized assignment there can intentionally replace earlier taint.
Callable values remain callable through an alternative union.

This is a binding-level correction. Exception-type matching, partially executed
`try` bodies, and shared-object mutation keep the analyzer's existing
approximations. Exception targets are excluded from the join; the method does
not simulate the runtime `UnboundLocalError` caused by reading a cleared target.

### Regression tests

Run the suite programmatically, including on Windows Node versions where the
Mocha CLI's module loader is incompatible:

```powershell
node --require tsx/cjs -e "const Mocha = require('mocha'); const m = new Mocha({timeout:180000}); m.addFile('test/python/test-python-try-except-scope-soundness.ts'); m.run(n => { process.exitCode = n ? 1 : 0 });"
npx tsc --noEmit
npx tsc -p tsconfig.change-impact.json --noEmit
npx prettier --check test/python/test-python-try-except-scope-soundness.ts docs/guide/python-try-except-scope-soundness.md
```

The unit harness calls the real method, value classes, variable-declaration
handler, and scope resolver. It covers new bindings, every handler position,
independent alternatives, ancestor writes, exception target forms, empty
parameters, nested handlers, tuple preservation, reference deduplication,
function/module boundaries, `orelse`, and final overrides.

The CLI tests run on Linux when `YASA_UAST4PY` points to a real executable, or
`deps/uast4py/uast4py` exists. They generate Python fixtures and a private rule
configuration under `logs/pr79-validation`, invoke `PythonAnalyzer` with
`--report <directory> --workerCount 1`, and check SARIF 2.1.0, exact sink lines,
source traces, and zero findings for clean controls. The `sanitizer` checker is
explicitly enabled for `shlex.quote` controls. The fixture source is analyzed;
its shell calls are never executed.

Use native Linux Node and dependencies in WSL. A reusable Linux runtime archive
may be extracted into a private tmpfs; set `ESBUILD_BINARY_PATH` to its Linux
esbuild and `NODE_PATH` to the shared dependency directory when needed. Always
install a `trap cleanup EXIT` that leaves the mount, unmounts it, and removes
the empty private mount directory. Never replace a shared runtime or dependency
directory. The Windows run explicitly skips the executable-dependent CLI suite.

The archived `uast4py` used for validation omits Python `else` bodies from its
output: its `TryStatement` has no `orelse` field. Therefore source-level `else`
handling remains limited by that parser. Direct UAST tests verify the engine's
`orelse` execution and its separation from exception alternatives. The parser
is outside this patch's scope.

## 中文

Python 的 `try`、`except`、`else` 和 `finally` 不为普通赋值创建新的词法作用域。
原实现存在三类漏报：首次在异常处理分支中创建的变量被丢弃；后面的异常处理分支
覆盖前面分支的污点；经 `getDefScope` 写入祖先作用域的变量未被快照和合并。
上述示例中，第一个处理分支的 `taint_src` 必须保留，不能被后续常量赋值抹去。

修复后，分析器对当前作用域及其祖先的绑定引用进行快照，范围止于最近的函数闭包
或模块。每个异常处理分支都从同一份 `try` 结束状态独立开始；正常路径先执行
UAST 中存在的 `orelse`，再与各处理分支合并。普通变量提升到对应定义作用域，
祖先变量仍在原作用域中合并，不产生重复的局部副本。

每个处理分支使用独立的临时作用域隔离异常目标变量。参数支持数组、单节点及
空值，同时支持标识符和真实 `uast4py` 输出的 `Literal("err")` 目标；忽略无名称的
`Literal(null)` 占位节点。异常目标不向外提升。合并时按引用去重并展开备选联合值，
保留元组结构和可调用值。`finally` 最后执行，因此其中的常量赋值或消毒赋值可以
有意覆盖此前的污点。

上面的命令可在仓库根目录运行。Windows 执行不依赖二进制解析器的单元测试；
WSL 配置真实 `uast4py` 后执行完整 CLI 测试。CLI 验证实际报告、准确的 sink 行号、
来源链路以及常量、消毒、异常目标和分支隔离等干净对照。测试仅静态分析 Python
代码，不执行示例中的系统命令。临时规则和报告不进入提交，不修改检查器注册表。

本次验证使用的归档解析器会直接丢弃 Python 的 `else` 语句体，并未输出 `orelse`。
因此，源码级 `else` 的完整支持仍受该解析器限制；单元测试直接提供 UAST 来验证
引擎在字段存在时的正确处理。本补丁不修改解析器，也不改变异常类型匹配、抛出前
部分执行或共享对象修改的既有近似，不模拟读取已清除异常目标时的运行时异常。
