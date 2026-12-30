# Extended Go and PHP security RuleConfig packs: batch 21 / 第 21 批扩展规则

Two opt-in packs add **60 rules: 30 Go and 30 PHP**. Each contains six return-value sources, 18 call sinks, and six contextual `FunctionCallSanitizer` rules. They use the registered `taint_flow_go_input` / `taint_flow_php_input` checkers; enable `sanitizer` to collect tags. Findings identify flows requiring review, including metadata access and resource selection; they do not establish exploitability.

本批新增 Go、PHP 各 30 条规则，均为 **6 来源 + 18 汇点 + 6 上下文净化规则**。使用现有语言检查器，并启用 `sanitizer` 收集标签。元数据、资源选择和写入均需结合授权边界审查；污点流告警本身不等于已确认漏洞。

## Loading / 加载

Pass the matching `resource/example-rule-config/rule_config_go_extended_ext21.json` or `resource/example-rule-config/rule_config_php_extended_ext21.json` to `--ruleConfigFile`. The CLI accepts one rule-config file; merge the top-level arrays when combining packs. The regression harness writes a complete CLI configuration with `GoAnalyzer` / `PhpAnalyzer`, the language checker plus `sanitizer`, `loadExternalRule: true` and `loadDefaultRule: false`. It invokes the actual `src/main.ts` entrypoint.

通过 `--ruleConfigFile` 指定对应文件。组合规则时合并顶层数组。测试关闭默认规则、启用外部规则，生成完整 CLI 配置并调用真实入口。下表参数均从 **0** 开始，不包含接收者。所有来源的 `scopeFile` 和 `scopeFunc` 均为 `all`。

## Go sources and sinks / Go 来源与汇点

The [fasthttp URI API](https://pkg.go.dev/github.com/valyala/fasthttp#URI) exposes parsed request URI components and its string form. A fragment or password may be absent in ordinary HTTP requests; these rules also cover URIs parsed from application input. Scheme normalization and path segmentation do not establish authorization. Receiver matching uses the parser spelling `*fasthttp.URI`; different import aliases may need project rules.

六个来源读取 URI 主机、完整字符串、协议、密码、片段及最后路径段。普通 HTTP 请求可能没有片段或密码；应用也可能解析外部传入的 URI。协议归一化和路径分段均不代表授权。接收者固定为 `*fasthttp.URI`，导入别名可能需要项目适配。

| Source / 来源     | Return / 返回值 |
| ----------------- | --------------- |
| `Host`            | []byte          |
| `String`          | string          |
| `Scheme`          | []byte          |
| `Password`        | []byte          |
| `Hash`            | []byte          |
| `LastPathSegment` | []byte          |

SQL text is queued by [pgx Batch.Queue](https://pkg.go.dev/github.com/jackc/pgx/v5#Batch.Queue), distinct from bound arguments; queueing alone does not execute it. The [Unix API](https://pkg.go.dev/golang.org/x/sys/unix) rules inspect path operands. Directory descriptors, timestamp values, xattr names/values, mount flags and mount data are outside this pack. `Openat2` resolution flags and directory descriptors require separate confinement review. Linux and package-version availability varies.

SQL 规则覆盖待执行批次的查询文本，排除绑定值。Unix 规则覆盖路径操作数；目录描述符、时间值、扩展属性名称及内容、挂载标志和数据不在本组参数范围内。应另行审查 `Openat2` 的解析限制与目录权限。API 是否可用取决于操作系统及库版本。

| Sink / 汇点    | Receiver / 接收者       | Args / 参数 | Category / 类别             |
| -------------- | ----------------------- | ----------- | --------------------------- |
| `Queue`        | `*pgx.Batch`            | 0           | `GoSqlExpression`           |
| `Fstatat`      | `golang.org/x/sys/unix` | 1           | `GoFilesystemMetadata`      |
| `UtimesNanoAt` | `golang.org/x/sys/unix` | 1           | `GoFilesystemTimestamp`     |
| `Futimesat`    | `golang.org/x/sys/unix` | 1           | `GoFilesystemTimestamp`     |
| `Renameat2`    | `golang.org/x/sys/unix` | 1, 3        | `GoFilesystemRename`        |
| `Linkat`       | `golang.org/x/sys/unix` | 1, 3        | `GoFilesystemLink`          |
| `Openat2`      | `golang.org/x/sys/unix` | 1           | `GoPathTraversal`           |
| `Statx`        | `golang.org/x/sys/unix` | 1           | `GoFilesystemMetadata`      |
| `Mkfifoat`     | `golang.org/x/sys/unix` | 1           | `GoFilesystemDestination`   |
| `Mount`        | `golang.org/x/sys/unix` | 0, 1        | `GoFilesystemMount`         |
| `Unmount`      | `golang.org/x/sys/unix` | 0           | `GoFilesystemMount`         |
| `Setxattr`     | `golang.org/x/sys/unix` | 0           | `GoFilesystemMetadataWrite` |
| `Removexattr`  | `golang.org/x/sys/unix` | 0           | `GoFilesystemMetadataWrite` |
| `Getxattr`     | `golang.org/x/sys/unix` | 0           | `GoFilesystemMetadata`      |
| `Listxattr`    | `golang.org/x/sys/unix` | 0           | `GoFilesystemMetadata`      |
| `Lsetxattr`    | `golang.org/x/sys/unix` | 0           | `GoFilesystemMetadataWrite` |
| `Lremovexattr` | `golang.org/x/sys/unix` | 0           | `GoFilesystemMetadataWrite` |
| `Lgetxattr`    | `golang.org/x/sys/unix` | 0           | `GoFilesystemMetadata`      |

## PHP sources and sinks / PHP 来源与汇点

The sources follow the engine’s `$request` qualified-call convention and the [Symfony Request implementation](https://github.com/symfony/http-foundation/blob/8.0/Request.php). They cover protocol metadata, port, authentication components and normalized query text. Proxy trust affects metadata provenance. Authentication text is input, not proof of successful authentication; ports can be numeric. Other receiver variable names require project-specific rules.

PHP 来源使用 `$request` 限定调用，覆盖协议、端口、认证信息与规范化查询字符串。可信代理配置会影响元数据来源；认证文本并不代表认证已成功。端口可能是数值，规则保守保留其来源。其他变量名需要相应项目规则。

| Source / 来源                |
| ---------------------------- |
| `request.getProtocolVersion` |
| `request.getPort`            |
| `request.getUser`            |
| `request.getPassword`        |
| `request.getUserInfo`        |
| `request.getQueryString`     |

[SQLSRV query](https://www.php.net/manual/en/function.sqlsrv-query.php) and [prepare](https://www.php.net/manual/en/function.sqlsrv-prepare.php) consume SQL in slot 1, excluding connection handles, bound values and options. [FTP functions](https://www.php.net/manual/en/ref.ftp.php) cover transfer paths, deletion, directories, permissions, metadata, listing and server-side commands. FTP transfers inspect both local and remote names; `ftp_chmod` inspects slot 2, excluding mode.

PHP 内置函数沿用引擎非限定函数名匹配约定，省略 `calleeType`；字面量 `global` 会导致这些调用无法匹配。同名项目方法可能被匹配，应按项目缩小范围。FTP 传输检查两个路径；权限规则检查文件名而非模式。元数据与列表属于授权边界审查，未必构成注入。静态测试不会连接数据库或 FTP 服务器。

| Sink / 汇点      | Args / 参数 | Category / 类别      |
| ---------------- | ----------- | -------------------- |
| `sqlsrv_query`   | 1           | `PhpSqlExpression`   |
| `sqlsrv_prepare` | 1           | `PhpSqlExpression`   |
| `ftp_get`        | 1, 2        | `PhpFtpTransferPath` |
| `ftp_put`        | 1, 2        | `PhpFtpTransferPath` |
| `ftp_nb_get`     | 1, 2        | `PhpFtpTransferPath` |
| `ftp_nb_put`     | 1, 2        | `PhpFtpTransferPath` |
| `ftp_delete`     | 1           | `PhpFtpDeletion`     |
| `ftp_rename`     | 1, 2        | `PhpFtpRename`       |
| `ftp_mkdir`      | 1           | `PhpFtpDestination`  |
| `ftp_rmdir`      | 1           | `PhpFtpDeletion`     |
| `ftp_chdir`      | 1           | `PhpFtpDirectory`    |
| `ftp_chmod`      | 2           | `PhpFtpPermissions`  |
| `ftp_size`       | 1           | `PhpFtpMetadata`     |
| `ftp_mdtm`       | 1           | `PhpFtpMetadata`     |
| `ftp_nlist`      | 1           | `PhpFtpListing`      |
| `ftp_rawlist`    | 1           | `PhpFtpListing`      |
| `ftp_exec`       | 1           | `PhpFtpCommand`      |
| `ftp_append`     | 1, 2        | `PhpFtpTransferPath` |

## Contextual sanitizers / 上下文净化边界

The Go [strings functions](https://pkg.go.dev/strings) return integer counts, comparisons or positions. PHP [string comparison functions](https://www.php.net/manual/en/function.strcmp.php) also return integers. These rules tag only returned numeric data used in SQL-expression contexts; they do not validate the original strings or authorize a resource. Slots are exactly `args: ["0"]`, with the arities below. Invalid arities, ignored returns, unrelated calls and filesystem/FTP contexts receive no mitigating tag. All twelve IDs occur only on this pack’s SQL sinks.

Go 函数返回计数、比较结果或位置，PHP 比较函数返回整数。这些规则仅标记返回数值在 SQL 表达式中的上下文，不净化原字符串，也不赋予资源访问权限。参数数目精确匹配；忽略返回值、错误参数数、其他调用及文件系统或 FTP 上下文均不获得对应标签。所有 ID 仅挂接本批 SQL 汇点。

The engine records `matchedSanitizerTags` rather than deleting findings. The harness verifies those tags, source/sink locations and SARIF code flows, then removes sanitizer definitions and verifies the tags disappear without losing flow locations. Numeric return values do not make a whole SQL expression safe when other untrusted operands are concatenated.

引擎保留带净化标签的告警。测试验证标签、精确位置和 SARIF 污点路径，再删除净化定义验证标签消失且位置保留。其他不可信操作数仍可能使整体 SQL 表达式不安全；标签不代表完整语句的安全证明。

| Language / 语言 | Function / 函数         | Arity / 参数数 | ID                                |
| --------------- | ----------------------- | -------------- | --------------------------------- |
| go              | `strings.Count`         | 2              | `ext21.go.count-number`           |
| go              | `strings.Compare`       | 2              | `ext21.go.compare-number`         |
| go              | `strings.Index`         | 2              | `ext21.go.index-number`           |
| go              | `strings.LastIndex`     | 2              | `ext21.go.lastindex-number`       |
| go              | `strings.IndexByte`     | 2              | `ext21.go.indexbyte-number`       |
| go              | `strings.LastIndexByte` | 2              | `ext21.go.lastindexbyte-number`   |
| php             | `strcmp`                | 2              | `ext21.php.strcmp-number`         |
| php             | `strcasecmp`            | 2              | `ext21.php.strcasecmp-number`     |
| php             | `strnatcmp`             | 2              | `ext21.php.strnatcmp-number`      |
| php             | `strnatcasecmp`         | 2              | `ext21.php.strnatcasecmp-number`  |
| php             | `strcoll`               | 2              | `ext21.php.strcoll-number`        |
| php             | `substr_compare`        | 3              | `ext21.php.substr_compare-number` |

## Global identity audit / 全局去重

The test dynamically enumerates **all tracked baseline JSON files** and uses `git diff-tree -r -M --diff-filter=AMR` plus `git cat-file --batch` to read every added, modified or renamed JSON version from **every PR1–PR82 manifest commit**, even commits without JSON changes. It recursively extracts source, sink and sanitizer entries, including test fixtures. Malformed JSON fixtures are counted and hashed. The sibling `../pr84` is scanned read-only, including tracked and untracked non-ignored JSON files, whenever present.

测试动态读取基线所有跟踪 JSON，并从清单中每个 PR 的实际 Git 差异读取新增、修改及重命名目标版本，而非仅依赖清单文件列表。没有 JSON 变更的提交仍有审计行。规则在任意嵌套位置均被递归提取；畸形解析器样例仍计数并哈希。若 PR84 存在，则只读扫描其所有未忽略 JSON。

Each new rule must be disjoint from historical and sibling rules under `(kind, fsig)`, `(calleeType || "", fsig)`, source-path and sanitizer-ID projections. The same checks reject within-batch collisions, receiver-only renaming and cross-kind callee reuse. Existing historical duplicates are tolerated; no new collision is admitted.

每条新规则同时检查规则种类与签名、接收者与签名、来源路径、净化 ID，并检查批内重复。只改接收者不能绕过种类签名检查；跨种类共享调用也受接收者投影约束。历史自身重复不属于本批改动，新规则不得与任何历史身份相撞。

| Audit item / 审计项                      | Value / 数值 |
| ---------------------------------------- | ------------ |
| Baseline + manifest rows / 基线及清单行  | 83           |
| JSON versions / JSON 版本                | 718          |
| RuleConfig-bearing versions / 含规则版本 | 117          |
| Historical projections / 历史投影        | 4580         |
| New rules / 新规则                       | 60           |
| New projections / 新投影                 | 132          |
| New collisions / 新增冲突                | 0            |

The test embeds a portable gzip snapshot covering the baseline and all 82 commits, with an independent SHA-256 over decompressed bytes and per-row content/inventory digests. Live inventory must reproduce every snapshotted row and identity; later manifest commits are scanned too. A missing manifest uses the verified snapshot. A present but incomplete or unreadable manifest fails closed. `YASA_REQUIRE_ALL_REFERENCES=1` requires live inventory; leave it unset for portable checkout testing.

内嵌 gzip 快照覆盖基线和全部 82 个提交，解压数据有独立 SHA-256，每行另有内容及投影摘要。实时审计必须完整复现快照；后续清单条目也会纳入。清单缺失时使用验证后的快照；清单存在但不完整或不可读时直接失败。设 `YASA_REQUIRE_ALL_REFERENCES=1` 强制实时审计。

Environment overrides: `YASA_PR83_MANIFEST`, `YASA_PR83_REPOSITORY`, `YASA_BASELINE_ROOT`, and `YASA_PR83_PR84_ROOT`. No personal paths are embedded.

## Reproduction / 复现

Install the checkout dependencies using the project’s usual workflow. Run these commands from the repository root:

```powershell
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
npx.cmd prettier --check resource/example-rule-config/rule_config_go_extended_ext21.json resource/example-rule-config/rule_config_php_extended_ext21.json test/rules-basic-handler/test-extended-go-php-ruleconfigs-batch21.ts docs/guide/extended-go-php-ruleconfigs-batch21.md
$env:YASA_PR83_LINUX_RUNTIME_TAR = 'path/to/linux-runtime.tar.gz'
node --require tsx/cjs -e "const Mocha=require('mocha');const m=new Mocha({reporter:'dot',timeout:780000});m.addFile('test/rules-basic-handler/test-extended-go-php-ruleconfigs-batch21.ts');m.loadFiles();m.run(n=>process.exitCode=n?1:0)"
```

Windows runs PHP natively and invokes programmatic Mocha under WSL for the native Go parser and the Linux PHP matrix. `YASA_PR83_LINUX_RUNTIME_TAR` must reference a trusted local archive containing Linux `node_modules` plus executable `tools/{node,esbuild,uast4go}` at its root. The test copies the current source into a private tmpfs, unpacks the runtime, applies `chmod +x "$runtime/repo/tools/"*`, sets `NODE_PATH` to the shared checkout dependencies and selects native `ESBUILD_BINARY_PATH` / `YASA_UAST4GO`. WSL needs tmpfs mount permission and sufficient memory. Do not substitute Windows native addons. `trap cleanup EXIT` unmounts on completion or failure and verifies cleanup.

Windows 原生运行 PHP；Go 使用 WSL 中真正的 Linux 解析器，并同时运行 Linux PHP 矩阵。运行时压缩包根目录须包含 Linux 依赖及上述三个工具。测试复制当前代码到独立 tmpfs，显式设定执行权限及环境变量，结束或失败均通过 EXIT trap 卸载。需要挂载权限与足够内存，不可混用 Windows 原生模块。直接在 Linux 运行同一 Mocha 命令时，应先设置可用的 `YASA_UAST4GO`。

The generated fixtures are static analyzer inputs. They are never executed as Go/PHP applications, never perform real mount/file/FTP/database operations, and deliberately include wrong-arity calls as negative matcher controls. They do not constitute Go compiler or external-service interoperability tests.

生成的样例仅供静态分析，不执行 Go/PHP 应用，不进行真实挂载、文件、FTP 或数据库操作。错误参数数调用是有意设置的匹配反例，不代表可编译的 Go 程序或外部服务互操作验证。

Artifacts are written below `report/pr83-validation-artifacts`; CLI config and logs are isolated there, and WSL copies its results back before cleanup. Loader singleton state is restored after tests. Constants, reassignment, non-sink arguments, alternate receiver spellings, secondary path operands and source-removal controls complement all 60 rule checks.

测试产物位于上述 report 子目录，配置与日志均隔离；WSL 在卸载前复制结果。结束后恢复规则加载器及净化匹配缓存。全部 60 条规则均有加载、结构和去重验证；另有常量、重新赋值、非汇点参数、错误接收者、第二路径参数与删除来源等对照。
