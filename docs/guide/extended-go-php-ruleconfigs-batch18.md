# Extended Go and PHP security RuleConfig packs: batch 18 / 第 18 批扩展规则

These two opt-in packs add **60 rules: 30 Go and 30 PHP**. Each pack contains
six return-value sources, 18 function-call sinks, and six contextual
`FunctionCallSanitizer` rules. They use the existing `taint_flow_go_input` and
`taint_flow_php_input` checkers. Enable the existing `sanitizer` checker to
collect sanitizer tags.

本批新增 Go、PHP 各 30 条规则，每组均为 **6 来源 + 18 汇点 + 6 上下文净化规则**。
规则按需加载；使用现有语言检查器和 `sanitizer` 检查器。本变更仅新增四个文件，
无需修改检查器注册表或其他规则集。告警表示应审查的污点流，不等同于已确认漏洞。

## Loading / 加载方法

Choose `resource/example-rule-config/rule_config_go_extended_ext18.json` or
`resource/example-rule-config/rule_config_php_extended_ext18.json` with
`--ruleConfigFile`. Use `GoAnalyzer` / `PhpAnalyzer`, the corresponding language
checker plus `sanitizer`, and `loadDefaultRule: false`, `loadExternalRule: true`
when reproducing the isolated regression matrix. The test generates complete
CLI configuration files and invokes the real `src/main.ts` entry point.

通过 `--ruleConfigFile` 指定上述对应语言文件。复现独立测试时，选择相应分析器、
语言检查器及 `sanitizer`，关闭默认规则并启用外部规则。测试会生成完整 CLI 配置，
并实际运行引擎入口。以下参数编号均从 **0** 开始，且不包含接收者。

## Go inventory / Go 规则清单

The six sources read client-influenced request headers through
`*fasthttp.RequestHeader`: `Peek`, `PeekBytes`, `PeekCanonical`, `RawHeaders`,
`Method`, and `MultipartFormBoundary`. Header decoding and protocol parsing do
not establish application trust. The fixtures convert the returned bytes to
strings. See the [fasthttp API](https://pkg.go.dev/github.com/valyala/fasthttp#RequestHeader).

六个来源分别读取指定头字段、字节键头字段、规范键头字段、原始头、请求方法及
表单边界。它们的接收者均为 `*fasthttp.RequestHeader`，作用域均为所有文件和函数。
协议约束并不代表业务可信；是否开放这些输入仍需结合应用场景判断。

| Sink / 汇点      | Callee / 接收者         | Arguments / 参数 | Review category / 审查类别 |
| ---------------- | ----------------------- | ---------------- | -------------------------- |
| `CopyFrom`       | `*pg.DB`                | 1                | `GoSqlExpression`          |
| `CopyTo`         | `*pg.DB`                | 1                | `GoSqlExpression`          |
| `Openat`         | `golang.org/x/sys/unix` | 1                | `GoPathTraversal`          |
| `Mkdirat`        | `golang.org/x/sys/unix` | 1                | `GoFilesystemDestination`  |
| `Renameat`       | `golang.org/x/sys/unix` | 1, 3             | `GoFilesystemRename`       |
| `Unlinkat`       | `golang.org/x/sys/unix` | 1                | `GoFilesystemDeletion`     |
| `Fchmodat`       | `golang.org/x/sys/unix` | 1                | `GoFilesystemPermissions`  |
| `Fchownat`       | `golang.org/x/sys/unix` | 1                | `GoFilesystemOwnership`    |
| `Mknodat`        | `golang.org/x/sys/unix` | 1                | `GoFilesystemDestination`  |
| `Faccessat`      | `golang.org/x/sys/unix` | 1                | `GoFilesystemMetadata`     |
| `Readlinkat`     | `golang.org/x/sys/unix` | 1                | `GoFilesystemMetadata`     |
| `Symlinkat`      | `golang.org/x/sys/unix` | 0, 2             | `GoFilesystemLink`         |
| `DialUDP`        | `net`                   | 2                | `GoNetworkDestination`     |
| `ListenUDP`      | `net`                   | 1                | `GoNetworkBinding`         |
| `ListenUnix`     | `net`                   | 1                | `GoUnixSocketPath`         |
| `ListenUnixgram` | `net`                   | 1                | `GoUnixSocketPath`         |
| `DialIP`         | `net`                   | 2                | `GoNetworkDestination`     |
| `ListenIP`       | `net`                   | 1                | `GoNetworkBinding`         |

The query argument in [go-pg CopyFrom / CopyTo](https://pkg.go.dev/github.com/go-pg/pg/v10#DB.CopyFrom)
is distinct from the reader/writer and bound values. Relative filesystem calls
inspect path arguments, including both rename/link endpoints; directory file
descriptors are outside these rules. See the [Unix API](https://pkg.go.dev/golang.org/x/sys/unix).
Network rules distinguish local binding from remote destinations and exclude
the local address in dial calls. See the [net API](https://pkg.go.dev/net).

SQL 规则检查查询文本，读写器和绑定值不属于该参数。相对文件系统调用检查路径，
不把目录描述符当作路径；目录描述符本身也不证明路径被安全限制。网络规则分别
覆盖本地绑定、远端目标和 Unix 套接字路径。元数据查询和绑定地址需要业务上下文。
类型导入别名可能需要对应的项目规则；测试固定了表中接收者的拼写。

## PHP inventory / PHP 规则清单

The sources are `request.getMethod`, `request.getHost`, `request.getHttpHost`,
`request.getSchemeAndHttpHost`, `request.getBaseUrl`, and `request.getBasePath`.
They use the engine's established `$request` qualified-call convention with
all-file/all-function scope. Host validation and proxy configuration do not
establish authorization to access another resource. See the
[Symfony Request implementation](https://github.com/symfony/http-foundation/blob/8.0/Request.php).

PHP 来源沿用引擎的 `$request` 限定调用约定，覆盖方法、主机、带端口主机、协议及
主机、基础 URL、基础路径。框架对格式的校验不等于对目标资源的授权；还应正确
配置可信代理及主机策略。其他变量名需要相应的项目规则。

PHP built-in sink and sanitizer signatures follow the baseline's unqualified
function-name convention: they omit `calleeType`. A literal `global` receiver
would prevent these calls from matching. Same-named project methods may also
match; narrow the signatures for projects that define such methods.

PHP 内置函数的汇点及净化规则沿用基线的非限定函数名约定，省略 `calleeType`。
字面量 `global` 不是全局函数的接收者类型，写入会导致漏报。同名项目方法也可能
匹配，因此存在此类方法的项目应按实际调用方式缩小规则范围。

| Sink / 汇点           | Callee / 接收者 | Arguments / 参数 | Review category / 审查类别 |
| --------------------- | --------------- | ---------------- | -------------------------- |
| `db2_prepare`         | `global`        | 1                | `PhpSqlExpression`         |
| `oci_parse`           | `global`        | 1                | `PhpSqlExpression`         |
| `fileinode`           | `global`        | 0                | `PhpFilesystemMetadata`    |
| `fileowner`           | `global`        | 0                | `PhpFilesystemMetadata`    |
| `filegroup`           | `global`        | 0                | `PhpFilesystemMetadata`    |
| `disk_free_space`     | `global`        | 0                | `PhpFilesystemMetadata`    |
| `disk_total_space`    | `global`        | 0                | `PhpFilesystemMetadata`    |
| `is_link`             | `global`        | 0                | `PhpFilesystemMetadata`    |
| `imagecreatefrombmp`  | `global`        | 0                | `PhpImagePath`             |
| `imagecreatefromwbmp` | `global`        | 0                | `PhpImagePath`             |
| `imagecreatefromxbm`  | `global`        | 0                | `PhpImagePath`             |
| `imagecreatefromavif` | `global`        | 0                | `PhpImagePath`             |
| `imagejpeg`           | `global`        | 1                | `PhpImageDestination`      |
| `imagepng`            | `global`        | 1                | `PhpImageDestination`      |
| `imagegif`            | `global`        | 1                | `PhpImageDestination`      |
| `imagewebp`           | `global`        | 1                | `PhpImageDestination`      |
| `imagebmp`            | `global`        | 1                | `PhpImageDestination`      |
| `imageavif`           | `global`        | 1                | `PhpImageDestination`      |

Preparing or parsing a statement still consumes SQL text:
[db2_prepare](https://www.php.net/manual/en/function.db2-prepare.php),
[oci_parse](https://www.php.net/manual/en/function.oci-parse.php).
Filesystem metadata functions consume paths; image encoders consume an output
filename in slot 1. See the PHP [filesystem](https://www.php.net/manual/en/ref.filesystem.php)
and [GD](https://www.php.net/manual/en/ref.image.php) references. Extension
availability depends on the deployment; static fixtures do not execute PHP.

预处理或解析语句仍会消费 SQL 文本，应使用参数绑定。文件元数据函数消费路径，
图像读取函数检查输入文件名，图像编码函数检查参数 1 的输出文件名。连接、图像
对象、编码质量和压缩等级不在相应规则的参数范围内。扩展是否可用取决于部署。

## Contextual sanitizers / 上下文净化边界

| Language / 语言 | Function / 函数    | Exact arity / 精确参数数 | ID                                   |
| --------------- | ------------------ | ------------------------ | ------------------------------------ |
| Go              | `math.Abs`         | 1                        | `ext18.go.absolute-number`           |
| Go              | `math.Ceil`        | 1                        | `ext18.go.ceiling-number`            |
| Go              | `math.Floor`       | 1                        | `ext18.go.floor-number`              |
| Go              | `math.Round`       | 1                        | `ext18.go.rounded-number`            |
| Go              | `math.RoundToEven` | 1                        | `ext18.go.even-rounded-number`       |
| Go              | `math.Signbit`     | 1                        | `ext18.go.sign-boolean`              |
| PHP             | `mb_strlen`        | 1                        | `ext18.php.character-count`          |
| PHP             | `strspn`           | 2                        | `ext18.php.initial-mask-count`       |
| PHP             | `strcspn`          | 2                        | `ext18.php.initial-complement-count` |
| PHP             | `substr_count`     | 2                        | `ext18.php.substring-count`          |
| PHP             | `similar_text`     | 2                        | `ext18.php.similarity-count`         |
| PHP             | `levenshtein`      | 2                        | `ext18.php.edit-distance`            |

All rules select argument 0 and explicitly use
`SANITIZER.FILTER_BY_FUNCTIONCALL`. These functions return numbers or a
boolean: see [Go math](https://pkg.go.dev/math), PHP
[mb_strlen](https://www.php.net/manual/en/function.mb-strlen.php),
[strspn](https://www.php.net/manual/en/function.strspn.php),
[strcspn](https://www.php.net/manual/en/function.strcspn.php),
[substr_count](https://www.php.net/manual/en/function.substr-count.php),
[similar_text](https://www.php.net/manual/en/function.similar-text.php), and
[levenshtein](https://www.php.net/manual/en/function.levenshtein.php).

Only the two SQL sinks in each pack reference these IDs. The tags describe
the **returned numeric/boolean value in an SQL expression**. They do not
validate the original input, another SQL fragment, a filename, or a network
address. Applications still need valid SQL syntax, finite-number/range checks,
error handling and authorization. The baseline preserves findings and records
matching IDs in SARIF `matchedSanitizerTags`; the test does not equate tags with
removing findings. Optional arities outside the table are conservatively
untagged. Similarity/edit-distance functions can have substantial runtime cost.

全部净化规则选择参数 0，并显式指定返回值净化场景。每组只有两个 SQL 汇点引用
这些 ID。标签仅描述返回数值或布尔值在 SQL 表达式中的用途，既不验证原始输入，
也不保证整条查询安全。其他查询片段、文件名及网络地址不能由此获得安全结论。
仍需检查 SQL 语法、数值范围和有限性、错误及授权。基线保留告警并在 SARIF 中
记录净化标签。测试覆盖丢弃返回值、错误参数数、错误接收者和不适用的汇点场景。
可选参数形式未被规则覆盖时不会得到标签；相似度计算的运行成本也应单独评估。

## Historical audit and portable fallback / 历史审计与可移植回退

The test dynamically reads every tracked baseline JSON and every added,
modified or renamed JSON discovered by `git diff-tree -M` in **all 76 manifest
commits, PR1–PR76**. It reads committed blobs through `git cat-file --batch`,
including shared registries, nested fixtures and configs outside the example
folder. The baseline has one intentionally malformed JSON fixture: it is
counted and hashed without contributing parsed rules. If sibling `../pr77`
exists, its tracked and nonignored untracked JSONs are inspected read-only in
both live and fallback modes.

Historical totals: **710 JSON versions, 109 RuleConfig-bearing versions and
4,076 distinct projections**. The projection-set SHA-256 is
`14b722bb95131d9778303ec1abd3410421ad6dc047b70256cdd7c0efe08506b4`.
Each new rule is checked for global and internal collisions under
`(kind, fsig)`, `(calleeType, fsig)`, `('source', path)` and sanitizer `id`.
The 60 new rules contribute **132 noncolliding projections**.

An embedded gzip snapshot contains every historical projection and all 77
audit rows, with content hashes, per-row projection hashes, and a payload
SHA-256 of `69c0611b97317dc89bb8592b2d969cfdbc96294529c1d6f9150288f529535800`.
It enables ordinary clones to run without the external contest manifest.
A present manifest requires a successful live audit; missing history never
silently falls back. `YASA_REQUIRE_ALL_REFERENCES=1` also forbids fallback.

测试动态枚举基线全部受 Git 跟踪的 JSON，及清单 PR1–PR76 每个提交实际新增、
修改、重命名的 JSON，不依赖人工筛选的文件列表。若同级 PR77 存在，则只读检查
其中受跟踪及未忽略的新 JSON。四类投影同时检查历史冲突和批内冲突。
内嵌 gzip 快照包含全部历史投影、77 行审计记录及多层 SHA-256 校验；清单缺失时
可在普通克隆中使用。清单存在但历史读取失败会明确失败，避免掩盖漏扫。

Reference locations can be overridden with `YASA_PR78_MANIFEST`,
`YASA_PR78_REPOSITORY`, `YASA_BASELINE_ROOT`, and `YASA_PR78_PR77_ROOT`.
以上环境变量用于指定清单、共享 Git 历史、基线及 PR77 位置，提交文件不包含用户路径。

## Verification and WSL runtime / 验证与 WSL 运行环境

Always run Mocha programmatically, from the repository root:

```sh
node --require tsx/cjs -e "const Mocha=require('mocha'); const m=new Mocha({reporter:'dot',timeout:780000}); m.addFile('test/rules-basic-handler/test-extended-go-php-ruleconfigs-batch18.ts'); m.loadFiles(); m.run(n=>{process.exitCode=n?1:0})"
npx tsc --noEmit
npx tsc -p tsconfig.change-impact.json --noEmit
npx prettier --check resource/example-rule-config/rule_config_go_extended_ext18.json resource/example-rule-config/rule_config_php_extended_ext18.json test/rules-basic-handler/test-extended-go-php-ruleconfigs-batch18.ts docs/guide/extended-go-php-ruleconfigs-batch18.md
```

On Windows, set `YASA_PR78_LINUX_RUNTIME_TAR` to a prebuilt **Linux** archive
containing `node_modules`, `tools/node`, `tools/esbuild`, and `tools/uast4go`.
Use `npx.cmd` if PowerShell blocks `npx.ps1`. The Windows suite runs native PHP
scans and delegates the complete suite to WSL. It copies source files into a
temporary tmpfs, extracts the Linux archive, marks tools executable, and sets
`NODE_PATH` to the shared engine dependencies, `ESBUILD_BINARY_PATH` and
`YASA_UAST4GO` to the extracted Linux binaries. The runtime's own Linux modules
take precedence. Do not tar Windows `node_modules` into WSL.

The shell installs `trap cleanup EXIT`, changes to `/` before unmounting,
unmounts and removes its temporary directory, and checks `findmnt -rn -t tmpfs`
for its mount. Verification should leave zero PR78 temporary mounts; WSL's own
system tmpfs mounts remain. Native Linux users can run directly with Linux
dependencies and `YASA_UAST4GO` pointing to the real parser binary.

Each language gets three real CLI scans: production rules, sources removed,
and sanitizers removed. The suite checks completed scan summaries, exact
entrypoint counts, SARIF source/sink locations and snippets, all 60 APIs,
constant inputs, overwritten sources, selected versus ignored arguments, and
contextual tags. Deliberate wrong-arity cases are parser fixtures; these
projects are statically analyzed, not compiled or executed as applications.
Go can duplicate a sanitizer tag across intermediate calls; the assertions
normalize IDs with a set while validating every original tag's location and
scenario. Reports are temporary under `report/pr78-validation-artifacts`.

Windows 验证需设置上述 Linux 压缩包环境变量，不能打包 Windows 原生依赖充当
Linux 运行环境。脚本在 tmpfs 内使用真实 Node、esbuild 和 uast4go，退出时通过
trap 切换目录、卸载并删除临时挂载。检查时应确认 PR78 临时挂载为零，系统自身
的 tmpfs 不属于遗留挂载。每种语言运行三次真实 CLI 扫描，分别验证生产配置、
去来源和去净化规则。测试核对入口数、源汇位置、代码片段和上下文标签，并检查
常量、重赋值、错误参数、错误接收者及非目标参数。最终提交前删除临时报告及
`node_modules` 联接，保留且仅保留两份规则、一份测试和本双语指南。
