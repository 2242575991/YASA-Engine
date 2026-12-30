# Extended Go and PHP RuleConfig packs: batch 24 / Go 与 PHP 扩展规则第 24 批

Adds 60 opt-in rules, 30 for each language: six return-value sources, eighteen argument sinks and six contextual FunctionCallSanitizer rules. No engine code, registered checker definitions or default packs change.

本批新增 60 条可选规则，每种语言包含 6 条返回值来源、18 条参数汇点和 6 条上下文函数净化规则；引擎、检查器注册表及默认规则包保持现有行为。

## Loading / 加载

Use `--ruleConfigFile` with `resource/example-rule-config/rule_config_go_extended_ext24.json` or `resource/example-rule-config/rule_config_php_extended_ext24.json`. Enable the matching `taint_flow_go_input` / `taint_flow_php_input` checker and `sanitizer`. The CLI accepts one config file; combine top-level arrays to compose packs. Tests use the actual CLI with external rules enabled and default rules disabled.

通过 --ruleConfigFile 选择对应文件，并启用语言检查器与 sanitizer 检查器。组合规则包时合并 JSON 顶层数组。测试调用真实 CLI，开启外部规则并关闭默认规则。下表参数编号从 0 开始，不包含接收者。

## Go sources / Go 来源

The [Fiber v2 Ctx API](https://docs.gofiber.io/v2.x/api/ctx/) exposes raw body, URL and client metadata. Rules match the parser receiver `*fiber.Ctx`; import aliases and Fiber v3 require project-specific review. Proxy configuration controls IP/protocol provenance. Scheme and address normalization do not establish authorization. Array-valued IPs are joined only in static test inputs.

Go 来源覆盖原始请求体、完整 URL、基础 URL、客户端 IP、代理地址列表与协议。接收者按 Fiber v2 的 \*fiber.Ctx 类型匹配；导入别名及 v3 需单独适配。可信代理设置影响 IP 和协议数据来源；归一化不代表授权。全部来源设置 scopeFile: all 与 scopeFunc: all。

| Source / 来源 | Receiver / 接收者 |
| ------------- | ----------------- |
| `BodyRaw`     | `*fiber.Ctx`      |
| `BaseURL`     | `*fiber.Ctx`      |
| `IP`          | `*fiber.Ctx`      |
| `IPs`         | `*fiber.Ctx`      |
| `OriginalURL` | `*fiber.Ctx`      |
| `Protocol`    | `*fiber.Ctx`      |

## Go sinks / Go 汇点

[sqlitex](https://pkg.go.dev/zombiezen.com/go/sqlite/sqlitex) ExecuteScript consumes SQL text in slot 1. The FS helpers consume SQL file names in slot 2; filesystem objects, connections and options are excluded. [Unix](https://pkg.go.dev/golang.org/x/sys/unix) rules inspect pathname operands for metadata, permissions, root changes, watches, timestamps and device revocation. Descriptor and flag operands are excluded. BSD-only APIs and newer Linux calls depend on OS, architecture, package version and privilege; the static fixtures do not prove platform availability.

SQL 文本与 SQL 文件路径分别使用独立属性。Unix 规则覆盖路径相关的敏感操作；目录描述符、模式、标志和时间结构均不作为路径。BSD 专用接口及较新的 Linux 调用受平台、版本与权限限制；这些规则是静态审查提示，路径来自输入并不自动等于可利用漏洞。

| Sink / 汇点          | Receiver / 接收者                 | Args / 参数 | Attribute / 属性          |
| -------------------- | --------------------------------- | ----------- | ------------------------- |
| `ExecuteScript`      | `zombiezen.com/go/sqlite/sqlitex` | 1           | `GoSqlExpression`         |
| `ExecuteScriptFS`    | `zombiezen.com/go/sqlite/sqlitex` | 2           | `GoSqlFilePath`           |
| `ExecuteTransientFS` | `zombiezen.com/go/sqlite/sqlitex` | 2           | `GoSqlFilePath`           |
| `PrepareTransientFS` | `zombiezen.com/go/sqlite/sqlitex` | 2           | `GoSqlFilePath`           |
| `Faccessat2`         | `golang.org/x/sys/unix`           | 1           | `GoFilesystemAccess`      |
| `Statfs`             | `golang.org/x/sys/unix`           | 0           | `GoFilesystemMetadata`    |
| `Llistxattr`         | `golang.org/x/sys/unix`           | 0           | `GoFilesystemMetadata`    |
| `OpenTree`           | `golang.org/x/sys/unix`           | 1           | `GoFilesystemMount`       |
| `PivotRoot`          | `golang.org/x/sys/unix`           | 0, 1        | `GoFilesystemRoot`        |
| `InotifyAddWatch`    | `golang.org/x/sys/unix`           | 1           | `GoFilesystemWatch`       |
| `FanotifyMark`       | `golang.org/x/sys/unix`           | 4           | `GoFilesystemWatch`       |
| `Lutimes`            | `golang.org/x/sys/unix`           | 0           | `GoFilesystemTimestamp`   |
| `UtimesNano`         | `golang.org/x/sys/unix`           | 0           | `GoFilesystemTimestamp`   |
| `Utimes`             | `golang.org/x/sys/unix`           | 0           | `GoFilesystemTimestamp`   |
| `NameToHandleAt`     | `golang.org/x/sys/unix`           | 1           | `GoFilesystemMetadata`    |
| `Chflags`            | `golang.org/x/sys/unix`           | 0           | `GoFilesystemPermissions` |
| `Undelete`           | `golang.org/x/sys/unix`           | 0           | `GoFilesystemRestore`     |
| `Revoke`             | `golang.org/x/sys/unix`           | 0           | `GoFilesystemRevoke`      |

## PHP sources / PHP 来源

Sources follow the engine's qualified `$request` call spelling and [Symfony Request](https://github.com/symfony/http-foundation/blob/8.2/Request.php). They cover raw request URI, server script metadata, client IP lists and negotiated language/format metadata. The format/language methods may return defaults or an application-maintained finite mapping; taint retention is conservative and does not imply arbitrary attacker-controlled text. Trusting proxies or server variables is an application decision.

PHP 来源按 $request->method() 的限定调用匹配，覆盖请求 URI、脚本名、IP 列表及协商后的语言或格式。协商结果可能来自默认值或应用维护的有限映射；保守标记其来源不代表可任意注入。其他接收者变量名需要项目规则。

| Source / 来源                  |
| ------------------------------ |
| `request.getRequestUri`        |
| `request.getScriptName`        |
| `request.getClientIps`         |
| `request.getPreferredLanguage` |
| `request.getRequestFormat`     |
| `request.getPreferredFormat`   |

## PHP sinks / PHP 汇点

[expect_popen](https://www.php.net/manual/en/function.expect-popen.php) consumes a shell command in slot 0. Other rules inspect directory, compressed-file, link, access-check, [xdiff file transform](https://www.php.net/manual/en/ref.xdiff.php), archive and image paths. All xdiff input and output paths are included, including the fourth merge destination. [iptcembed](https://www.php.net/manual/en/function.iptcembed.php) reads its image path from slot 1, excluding the metadata payload.

PHP 内置或扩展函数遵循引擎的非限定函数名匹配，省略 calleeType；同名项目方法可能被匹配，需要项目级审查。部分接口依赖 Expect、GD、EXIF、bz2、xdiff 或 RAR 扩展。旧 ZIP 接口在较新 PHP 中可能已弃用；图像格式支持依赖扩展构建。规则不代表推荐使用相应接口。

| Sink / 汇点              | Args / 参数 | Attribute / 属性        |
| ------------------------ | ----------- | ----------------------- |
| `expect_popen`           | 0           | `PhpShellCommand`       |
| `dir`                    | 0           | `PhpDirectoryPath`      |
| `bzopen`                 | 0           | `PhpCompressedFilePath` |
| `linkinfo`               | 0           | `PhpFilesystemMetadata` |
| `is_executable`          | 0           | `PhpFilesystemAccess`   |
| `xdiff_file_diff`        | 0, 1, 2     | `PhpFileTransformPath`  |
| `xdiff_file_patch`       | 0, 1, 2     | `PhpFileTransformPath`  |
| `xdiff_file_bdiff`       | 0, 1, 2     | `PhpFileTransformPath`  |
| `xdiff_file_bpatch`      | 0, 1, 2     | `PhpFileTransformPath`  |
| `xdiff_file_merge3`      | 0, 1, 2, 3  | `PhpFileTransformPath`  |
| `zip_open`               | 0           | `PhpArchivePath`        |
| `rar_open`               | 0           | `PhpArchivePath`        |
| `exif_thumbnail`         | 0           | `PhpImagePath`          |
| `iptcembed`              | 1           | `PhpImagePath`          |
| `imagecreatefromgd`      | 0           | `PhpImagePath`          |
| `imagecreatefromgd2`     | 0           | `PhpImagePath`          |
| `imagecreatefromxpm`     | 0           | `PhpImagePath`          |
| `imagecreatefromgd2part` | 0           | `PhpImagePath`          |

## Contextual sanitizers / 上下文净化

Go [strings](https://pkg.go.dev/strings) position/search functions and [utf8.RuneCountInString](https://pkg.go.dev/unicode/utf8#RuneCountInString) return integers. Their IDs are accepted only by ExecuteScript's SQL-text sink. PHP [string comparisons](https://www.php.net/manual/en/function.strncmp.php), one-argument [str_word_count](https://www.php.net/str_word_count), [mb positions](https://www.php.net/mb_strpos) and [mb_substr_count](https://www.php.net/mb_substr_count) return integers (position lookup can also return false). Their IDs are accepted only by expect_popen's shell-command sink. Returned scalar values have no shell metacharacters; this does not authorize a command or establish whole-command safety.

净化规则仅标记返回值，采用 SANITIZER.FILTER_BY_FUNCTIONCALL、args: ["0"] 和精确参数数。Go 整数仅在 SQL 文本上下文获得标签；PHP 整数或 false 仅在命令上下文获得标签。原始字符串不被净化，文件系统上下文不认可这些标签。忽略返回值、不同参数数、其他函数或接收者均不得获得对应标签。str_word_count 仅建模单参数的整数返回形式，带格式参数返回数组的重载不匹配。

| Language / 语言 | Function / 函数                  | Arity / 参数数 | ID                                  |
| --------------- | -------------------------------- | -------------- | ----------------------------------- |
| go              | `strings.IndexAny`               | 2              | `ext24.go.indexany-number`          |
| go              | `strings.LastIndexAny`           | 2              | `ext24.go.lastindexany-number`      |
| go              | `strings.IndexRune`              | 2              | `ext24.go.indexrune-number`         |
| go              | `strings.IndexFunc`              | 2              | `ext24.go.indexfunc-number`         |
| go              | `strings.LastIndexFunc`          | 2              | `ext24.go.lastindexfunc-number`     |
| go              | `unicode/utf8.RuneCountInString` | 1              | `ext24.go.runecountinstring-number` |
| php             | `strncmp`                        | 3              | `ext24.php.strncmp-number`          |
| php             | `strncasecmp`                    | 3              | `ext24.php.strncasecmp-number`      |
| php             | `str_word_count`                 | 1              | `ext24.php.str_word_count-number`   |
| php             | `mb_strpos`                      | 2              | `ext24.php.mb_strpos-number`        |
| php             | `mb_strrpos`                     | 2              | `ext24.php.mb_strrpos-number`       |
| php             | `mb_substr_count`                | 2              | `ext24.php.mb_substr_count-number`  |

The engine retains findings with `matchedSanitizerTags`. A tag is scoped evidence about a transformed value, not a suppression or a proof that a concatenation containing other untrusted values is safe. Tests check exact tags, sink attributes, source/sink snippets and SARIF line locations, and rerun after removing sources and sanitizer definitions.

引擎保留携带净化标签的告警。标签不等于自动抑制，也不证明包含其他不可信操作数的 SQL 或命令安全。测试核对标签、汇点属性、来源与汇点代码片段及 SARIF 行号，再分别移除来源与净化定义验证因果关系。

## Global identity audit / 全局去重

The test dynamically reads every tracked baseline JSON, then uses Git diff-tree with rename detection and AMR filtering plus cat-file batch reads for every JSON version added, modified or renamed by all PR1–PR84 manifest commits. Recursive extraction includes nested RuleConfigs and test fixtures. Malformed JSON fixtures remain counted and content-hashed. Commits without JSON changes retain an audit row.

测试读取基线全部跟踪 JSON，再逐个检查清单提交的真实差异，不依赖清单中的文件列表。新增、修改、重命名目标版本均被读取；嵌套配置与测试样例均纳入。畸形 JSON 样例仍计数并哈希，没有 JSON 变更的提交也有审计行。若兄弟工作树 PR85 与 PR87 存在，则只读扫描其跟踪及未忽略 JSON，不修改这些目录。每条新规则同时检查种类与签名、接收者与签名、来源路径和净化 ID，并拒绝批内重复。

Each new rule is disjoint under `(kind, fsig)`, `(calleeType || "", fsig)`, `('source', path)` and sanitizer ID projections. Receiver-only changes and cross-kind callee reuse cannot bypass the audit. Historical duplicates are tolerated; no new collision is accepted.

| Audit / 审计                             | Value / 数值 |
| ---------------------------------------- | ------------ |
| Baseline + manifest rows / 基线及清单行  | 85           |
| JSON versions / JSON 版本                | 722          |
| RuleConfig-bearing versions / 含规则版本 | 121          |
| Historical projections / 历史投影        | 4844         |
| New rules / 新增规则                     | 60           |
| New projections / 新增投影               | 132          |
| New collisions / 新增冲突                | 0            |

The embedded portable gzip snapshot contains all 85 audit rows and historical projections. An independent SHA-256 checks decompressed bytes; row content and identity sets have separate digests. Live mode must reproduce every snapshotted row and projection, while scanning later manifest additions too. A missing manifest uses the verified snapshot; a present incomplete or unreadable manifest fails closed. Siblings are scanned in both modes when present.

内嵌便携 gzip 快照覆盖基线及全部 84 个提交。解压后字节由独立 SHA-256 验证，每行内容及投影另有摘要。实时模式须复现快照并检查后续新增清单项；仅当清单缺失时回退快照。清单存在但不完整或不可读时直接失败。设置 YASA_REQUIRE_ALL_REFERENCES=1 强制实时历史审计。上述环境变量可覆盖清单、仓库、基线和两个兄弟目录；文件不嵌入个人路径。

Overrides: `YASA_PR86_MANIFEST`, `YASA_PR86_REPOSITORY`, `YASA_BASELINE_ROOT`, `YASA_PR86_PR85_ROOT`, `YASA_PR86_PR87_ROOT`. No personal paths are embedded.

## Reproduction / 复现

Install the project's dependencies and run from this checkout's root:

```powershell
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
npx.cmd prettier --check resource/example-rule-config/rule_config_go_extended_ext24.json resource/example-rule-config/rule_config_php_extended_ext24.json test/rules-basic-handler/test-extended-go-php-ruleconfigs-batch24.ts docs/guide/extended-go-php-ruleconfigs-batch24.md
$env:YASA_PR86_LINUX_RUNTIME_TAR = 'path/to/linux-runtime.tar.gz'
node --require tsx/cjs -e "const Mocha=require('mocha');const m=new Mocha({reporter:'dot',timeout:780000});m.addFile('test/rules-basic-handler/test-extended-go-php-ruleconfigs-batch24.ts');m.loadFiles();m.run(n=>process.exitCode=n?1:0)"
```

Windows runs PHP natively and invokes the complete Go/PHP matrix using programmatic Mocha in WSL. The trusted local runtime archive must contain Linux node_modules and tools/{node,esbuild,uast4go} at its root. The harness copies current source into private tmpfs, unpacks the archive, runs `chmod +x "$runtime/repo/tools/"*`, exports `NODE_PATH="$track_root/YASA-Engine/node_modules"`, `ESBUILD_BINARY_PATH="$runtime/repo/tools/esbuild"` and `YASA_UAST4GO="$runtime/repo/tools/uast4go"`. `trap cleanup EXIT` unmounts on success or failure and verifies cleanup. WSL needs mount permission and enough memory. Linux can run the same programmatic Mocha command directly with its native dependencies and YASA_UAST4GO.

Windows 原生运行 PHP，并在 WSL 私有 tmpfs 中用 Linux 原生依赖运行完整 Go/PHP 矩阵。压缩包需来自可信本地来源，含 node_modules 与 tools/{node,esbuild,uast4go}，禁止混用 Windows 原生模块。测试设置工具执行权限及上述环境变量；EXIT trap 在成功或失败时卸载并检查清理。需要挂载权限及足够内存。直接在 Linux 运行时设置原生解析器即可。

Fixtures contain benign symbolic input and are consumed only by the static analyzer. Go/PHP applications and sensitive API calls are never executed. Wrong-arity fixtures intentionally test matcher boundaries; they are not compiler or service interoperability checks. Controls include constants, reassignment, excluded arguments, secondary path operands, alternate source receivers, wrong contexts and ignored sanitizer returns.

样例仅用于静态分析，不执行 Go/PHP 应用，不实际执行文件、挂载、数据库或命令操作。错误参数数是匹配器反例，不表示通过语言编译或外部服务互操作验证。测试覆盖全部 60 条规则，另有常量、重赋值、非敏感参数、第二路径、错误接收者、错误上下文及忽略返回值等对照。

Artifacts are isolated below `report/pr86-validation-artifacts`; WSL results are copied back before unmount. Loader configuration and sanitizer singleton state are restored after tests.

测试产物隔离保存在 report/pr86-validation-artifacts，WSL 卸载前复制结果；测试结束后恢复规则加载器、配置与净化缓存状态。
