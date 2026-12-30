# PHP switch and try/catch soundness / PHP 分支污点合并修复

## English

`PhpAnalyzer` must preserve possible source-to-sink flows across switch cases and
exception handlers. This engine fix changes PHP analysis without changing checker
registrations or rule packs.

A literal switch now searches for the first matching literal case before choosing
the default. Starting at that entry point, it executes subsequent case bodies until
break, return, throw, or continue. Break belongs to the switch and is consumed;
other completion signals remain available to the enclosing construct. Case bodies
share their enclosing PHP variable bindings, so an assignment can reach both a
later case and a sink after the switch.

For example, the matching case below takes precedence over the earlier default:

```php
$cmd = 'safe';
switch ('exec') {
    default: $cmd = 'safe'; break;
    case 'exec': $cmd = $_GET['c']; break;
}
system($cmd);
```

Try/catch analysis takes a snapshot after the try body, including lexical bindings
up to the enclosing function, method, or file. Every catch starts from that same
snapshot. Each catch parameter receives the original thrown value, or a deduplicated
union of thrown alternatives. A local throw stack protects pending outer values
and prevents caught values from contaminating a subsequent try.

Normal try outcomes and alternative catch outcomes are joined using deduplicated
`UnionValue`s. A definitely thrown try enters the handlers and contributes no
additional normal fallthrough outcome. An unknown conditional throw retains its
possible continuing path. Unchanged bindings retain their original value objects.
New catch bindings are removed before another catch is evaluated.

Finally executes after the join, including when a branch returns or throws. Its
assignments and configured sanitizers therefore apply to the merged value:

```php
$cmd = 'safe';
try { $cmd = $_GET['c']; }
catch (Exception $e) { $cmd = 'safe'; }
finally { $cmd = escapeshellarg($cmd); }
system($cmd);
```

Return signals are isolated at function-call and conditional-branch boundaries.
An unconditional return stops case fallthrough; a return on only one unknown
conditional branch does not hide the other path.

The regression suite exercises the real PHP parser and analyzer, then launches
`src/main.ts` with `--analyzer PhpAnalyzer --report <dir> --workerCount 1`.
It checks SARIF 2.1.0, exact sink locations, source and sink trace locations in the
same fixture, and the absence of findings in clean controls. It derives temporary
rules from `test/php/rule_config.json`, replacing the test sink with `system`.
All generated inputs, rules, logs, and CLI reports remain under
`report/pr82-soundness`. PHP fixture code is analyzed, never executed.

Run the suite programmatically from the repository root:

```sh
node --require tsx/cjs -e "const Mocha = require('mocha'); const mocha = new Mocha({ timeout: 120000 }); mocha.addFile('test/php/test-php-switch-and-try-catch-soundness.ts'); mocha.run(failures => require('log4js').shutdown(() => process.exit(failures ? 1 : 0)));"
npx tsc --noEmit
npx tsc -p tsconfig.change-impact.json --noEmit
```

On Windows PowerShell, use `npx.cmd` for the two compiler commands.

The existing analyzer convention of strict literal equality is preserved. This
change does not implement PHP's version-dependent loose comparison rules or
redesign unknown-discriminant switch analysis. Catch clauses remain conservative
alternatives without exact exception-type dispatch. Snapshots cover lexical
bindings; they do not provide deep isolation of mutable objects, reference aliases,
or the separate global/static storage maps.

## 中文

本修复改进 `PhpAnalyzer` 对 switch 和 try/catch/finally 的控制流及污点传播建模，
无需修改 checker 注册表或规则包。

对于字面量 switch，分析器先查找第一个匹配的 case；找不到时才选择 default。
从选中的分支开始，继续执行后续 case，直到遇到 break、return、throw 或 continue。
switch 消费自己的 break，其余控制流信号保留给外层结构。case 语句块共享外层 PHP
变量绑定，因此前一个 case 的赋值能够到达后续 case 以及 switch 后的 sink。

try 语句执行后，分析器保存当前词法作用域直到所在函数、方法或文件作用域的变量绑定。
每个 catch 都从同一份 try 后快照开始，避免前一个 catch 的赋值覆盖或污染后一个分支。
所有 catch 参数均可取得原始抛出值；多个抛出值通过去重后的联合值传递。
局部异常栈在退出 try 后恢复外层状态，避免异常值泄漏或被前一个 catch 消耗。

正常完成的 try 分支与各 catch 分支通过去重的 `UnionValue` 合并。
若 try 必然抛出异常，其后续执行经由 catch，不额外保留一条不经过 catch 的正常路径。
对于未知条件下的 throw，仍保留条件不成立时的继续执行路径。未改变的变量保留原值，
在某个 catch 中新增的绑定不会直接泄漏到另一个 catch。

finally 在分支合并后执行，包括分支中发生 return 或 throw 的情况。
因此，finally 中显式覆盖为安全值或调用已配置的 sanitizer，能够作用于合并后的值。
函数调用和条件分支会隔离 return 信号，既停止真正不可达的 case，也保留可能执行的路径。

新增测试使用真实 PHP 解析器和分析器，并启动 `src/main.ts` CLI，指定
`--analyzer PhpAnalyzer --report <dir> --workerCount 1`，验证 SARIF 2.1.0、
准确的 sink 行号、同一测试文件中的 source-to-sink 轨迹，以及干净对照样例零告警。
临时规则从既有 PHP 测试规则派生，仅将测试 sink 换为 `system`；输入、规则和扫描报告
均位于 `report/pr82-soundness`。测试不会执行 PHP 样例中的命令。

运行方式见上方命令。Windows PowerShell 中使用 `npx.cmd` 执行类型检查。

本修复保留现有的字面量严格相等约定，不扩展 PHP 随版本变化的宽松比较语义，
也不重构未知 switch 判别式的分支算法。catch 仍采用保守的多分支近似，不执行精确异常类型分派。
快照针对词法变量绑定，不提供可变对象、引用别名以及独立 global/static 存储的深层隔离。
