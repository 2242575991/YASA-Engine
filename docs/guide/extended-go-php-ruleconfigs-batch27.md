# Extended Go and PHP RuleConfig packs: batch 27 / Go 与 PHP 扩展规则第 27 批

Adds 60 opt-in rules: each language has six return-value sources, eighteen argument sinks and six contextual FunctionCallSanitizer rules. Load the Go or PHP JSON through `--ruleConfigFile`, enable `taint_flow_go_input` or `taint_flow_php_input` plus `sanitizer`, and set `loadExternalRule: true`. Combine top-level arrays when composing configs; the CLI takes one file. No checker registration or engine change is required.

本批新增 60 条可选规则，每种语言各有 6 条返回值来源、18 条参数汇点和 6 条上下文函数净化规则。通过 `--ruleConfigFile` 选择 `resource/example-rule-config/rule_config_go_extended_ext27.json` 或 `rule_config_php_extended_ext27.json`，启用相应语言检查器及 sanitizer，并开启外部规则加载。组合配置时合并顶层数组。以下参数均从 0 开始，不含接收者；规则不是漏洞可利用性的证明。

## Sources / 来源

Go rules use [fasthttp](https://pkg.go.dev/github.com/valyala/fasthttp) request headers, peer addresses and request URI. Header arrays are joined only in static fixtures. Peer IP/address values are constrained by the transport and proxy deployment; they still carry external provenance. Types are parser receiver spellings, so review import aliases for a real project.

Go 覆盖 Cookie 字节键查询、同名头的全部值、头名列表、远端地址、远端 IP 和请求 URI。数组仅在样例中拼接；远端地址受网络及代理部署约束，不代表攻击者可以构造任意文本。所有来源配置 scopeFile: all 和 scopeFunc: all。

| Go fsig / 签名 | Receiver / 接收者         |
| -------------- | ------------------------- |
| `CookieBytes`  | `*fasthttp.RequestHeader` |
| `PeekAll`      | `*fasthttp.RequestHeader` |
| `PeekKeys`     | `*fasthttp.RequestHeader` |
| `RemoteAddr`   | `*fasthttp.RequestCtx`    |
| `RemoteIP`     | `*fasthttp.RequestCtx`    |
| `URI`          | `*fasthttp.RequestCtx`    |

PHP uses the engine's qualified `$request->method()` spelling for [Laravel Request](https://laravel.com/docs/12.x/requests). The URL methods exclude or include the query as defined by Laravel; segments may return arrays and bearerToken may return null. Application URL/proxy configuration affects provenance. Matching is tied to the variable spelling `request`, not verified framework identity; customize the rules for other variable names or unrelated objects.

PHP 来源包括路径、完整 URL、不含查询的 URL、单个路径段、全部路径段和 Bearer Token。测试把 segments 数组拼接后传给汇点。规则依赖引擎的 request 限定调用名，不进行 Laravel 运行时类型认证；换用其他变量名需调整规则，同名非框架对象也可能匹配。

| PHP fsig / 签名       |
| --------------------- |
| `request.path`        |
| `request.fullUrl`     |
| `request.url`         |
| `request.segment`     |
| `request.segments`    |
| `request.bearerToken` |

## Go sinks / Go 汇点

[sqlx](https://pkg.go.dev/github.com/jmoiron/sqlx) preparation rules inspect SQL text, while LoadFile helpers inspect a filename. Prepared statements do not make tainted SQL structure safe; bind values separately. [afero](https://pkg.go.dev/github.com/spf13/afero) rules inspect paths, excluding filesystem objects and reader contents. Access probes are review cues for path disclosure or later policy decisions, not arbitrary file writes.

Go 的 SQL 文本与 SQL 文件路径分别建模；参数化绑定不能保护由输入直接拼接的 SQL 结构。afero 仅检查路径，不把文件系统对象或 reader 内容当作路径；目录探测规则用于人工审查路径泄漏及后续授权逻辑。

[Unix mount and identity APIs](https://pkg.go.dev/golang.org/x/sys/unix) inspect mount paths, filesystem types/options, accounting output and hostname/domain bytes. FsconfigSetPath's path is slot 2; FsconfigSetString checks both key and value. Flags, descriptors and other numeric control operands are excluded. Availability depends on module version, OS, kernel and privilege; static tests do not execute these operations.

Unix 规则覆盖挂载路径、文件系统类型和选项、进程记账输出以及系统主机名/域名配置。MoveMount 的两个路径都检查；FsconfigSetString 的键和值都检查。描述符、标志等数值控制参数不纳入。平台、内核、模块版本和权限决定接口是否可用，测试仅做静态分析。

| fsig                   | Receiver / 接收者         | Args / 参数 | Attribute / 属性          |
| ---------------------- | ------------------------- | ----------- | ------------------------- |
| `PrepareNamed`         | `*sqlx.DB`                | 0           | `GoSqlExpression`         |
| `PrepareNamedContext`  | `*sqlx.DB`                | 1           | `GoSqlExpression`         |
| `LoadFile`             | `github.com/jmoiron/sqlx` | 1           | `GoSqlFilePath`           |
| `LoadFileContext`      | `github.com/jmoiron/sqlx` | 2           | `GoSqlFilePath`           |
| `MoveMount`            | `golang.org/x/sys/unix`   | 1, 3        | `GoFilesystemMount`       |
| `Fspick`               | `golang.org/x/sys/unix`   | 1           | `GoFilesystemMount`       |
| `Fsopen`               | `golang.org/x/sys/unix`   | 0           | `GoFilesystemType`        |
| `FsconfigSetPath`      | `golang.org/x/sys/unix`   | 2           | `GoFilesystemMount`       |
| `FsconfigSetPathEmpty` | `golang.org/x/sys/unix`   | 2           | `GoFilesystemMount`       |
| `FsconfigSetString`    | `golang.org/x/sys/unix`   | 1, 2        | `GoFilesystemMountOption` |
| `Acct`                 | `golang.org/x/sys/unix`   | 0           | `GoFilesystemWrite`       |
| `Setdomainname`        | `golang.org/x/sys/unix`   | 0           | `GoSystemIdentity`        |
| `Sethostname`          | `golang.org/x/sys/unix`   | 0           | `GoSystemIdentity`        |
| `WriteReader`          | `github.com/spf13/afero`  | 1           | `GoFilesystemWrite`       |
| `SafeWriteReader`      | `github.com/spf13/afero`  | 1           | `GoFilesystemWrite`       |
| `IsDir`                | `github.com/spf13/afero`  | 1           | `GoFilesystemAccess`      |
| `IsEmpty`              | `github.com/spf13/afero`  | 1           | `GoFilesystemAccess`      |
| `DirExists`            | `github.com/spf13/afero`  | 1           | `GoFilesystemAccess`      |

## PHP sinks / PHP 汇点

[InterBase](https://www.php.net/manual/en/function.ibase-query.php) rules model the explicit connection/transaction form with SQL at slot 1. Optional-connection SQL-first overloads need separate project rules. Bound values after the SQL are excluded. The remaining rules cover [FDF](https://www.php.net/manual/en/ref.fdf.php) document paths and embedded JavaScript, [PostScript](https://www.php.net/manual/en/ref.ps.php) output/includes/images and deferred PDF links, [Enchant](https://www.php.net/manual/en/function.enchant-broker-request-pwl-dict.php) dictionary paths, and GD image destinations.

PHP 的 ibase 规则建模显式连接/事务句柄形式，SQL 位于参数 1；省略连接、SQL 作为首参的重载需项目补充。其余覆盖 FDF 文档读写/引用及脚本，PostScript 文件/包含/图像及延迟链接，词典路径和图像输出路径。链接汇点提示文档接收者后续访问或启动行为，并不代表服务器立即请求 URL 或执行文件。

These functions require the corresponding extensions. FDF and some PostScript/GD APIs are legacy or version-dependent; Enchant dictionary-path configuration is deprecated in newer PHP. Bare PHP fsigs may also match same-named project methods. Resource handles, image types, coordinates, script names and field names are excluded when they are not the sensitive operand.

这些函数依赖相应扩展；FDF 等接口具有历史版本限制，Enchant 字典路径配置在新版 PHP 中弃用。省略 calleeType 的非限定函数名可能匹配项目同名方法，需按实际项目审核。资源句柄、图像类型、坐标、脚本名和字段名均与敏感参数分开。

| fsig                              | Args / 参数 | Attribute / 属性         |
| --------------------------------- | ----------- | ------------------------ |
| `ibase_query`                     | 1           | `PhpSqlExpression`       |
| `ibase_prepare`                   | 1           | `PhpSqlExpression`       |
| `fdf_open`                        | 0           | `PhpDocumentReadPath`    |
| `fdf_save`                        | 1           | `PhpDocumentWritePath`   |
| `fdf_set_file`                    | 1           | `PhpDocumentReference`   |
| `fdf_add_doc_javascript`          | 2           | `PhpDocumentScript`      |
| `fdf_set_javascript_action`       | 3           | `PhpDocumentScript`      |
| `ps_open_file`                    | 1           | `PhpDocumentWritePath`   |
| `ps_include_file`                 | 1           | `PhpDocumentIncludePath` |
| `ps_open_image_file`              | 2           | `PhpImageReadPath`       |
| `ps_add_pdflink`                  | 5           | `PhpDocumentReference`   |
| `ps_add_weblink`                  | 5           | `PhpDocumentLink`        |
| `ps_add_launchlink`               | 5           | `PhpDocumentLaunchPath`  |
| `enchant_broker_request_pwl_dict` | 1           | `PhpDictionaryPath`      |
| `enchant_broker_set_dict_path`    | 2           | `PhpDictionaryPath`      |
| `imagexbm`                        | 1           | `PhpImageWritePath`      |
| `imagegd`                         | 1           | `PhpImageWritePath`      |
| `imagewbmp`                       | 1           | `PhpImageWritePath`      |

## Contextual sanitizers / 上下文净化

Go [strings predicates](https://pkg.go.dev/strings) return booleans; formatted alone with fmt.Sprint they yield fixed true/false SQL tokens. Their six IDs are accepted only by PrepareNamed, not paths, mount options or PrepareNamedContext. Calling HasPrefix/Contains does not validate the original string: only the returned boolean receives the tag. In particular these rules never mark a branch's input as safe.

Go 的六个字符串谓词返回布尔值，fmt.Sprint 后是固定的 true/false SQL token，仅 PrepareNamed 接受其标签。原始字符串、条件分支中的输入和其他汇点不会被净化。净化规则并非把前缀匹配当成路径或 SQL 安全验证。

PHP [mb positions](https://www.php.net/manual/en/function.mb-stripos.php) and [grapheme functions](https://www.php.net/manual/en/ref.intl.grapheme.php) return integer positions/counts, false or (for invalid grapheme length input) null. These scalar values contain no SQL syntax when formatted as standalone values; false/null may yield an empty or invalid SQL expression and the tag does not guarantee query validity. Only ibase_query accepts these IDs. Sources of arguments remain tainted.

PHP 的位置与长度函数返回整数、false，部分失败情形返回 null；作为单个值格式化后不保留原始 SQL 元字符，但 false/null 可能生成空字符串或无效 SQL。标签仅供 ibase_query 上下文使用，不代表查询必然有效、被授权或完整 SQL 安全。全部净化采用精确参数数和 args: ["0"]，只标记返回值。

| Language / 语言 | fsig                | Arity / 参数数 | ID                                   |
| --------------- | ------------------- | -------------- | ------------------------------------ |
| go              | `Contains`          | 2              | `ext27.go.contains-boolean`          |
| go              | `ContainsAny`       | 2              | `ext27.go.containsany-boolean`       |
| go              | `ContainsRune`      | 2              | `ext27.go.containsrune-boolean`      |
| go              | `HasPrefix`         | 2              | `ext27.go.hasprefix-boolean`         |
| go              | `HasSuffix`         | 2              | `ext27.go.hassuffix-boolean`         |
| go              | `EqualFold`         | 2              | `ext27.go.equalfold-boolean`         |
| php             | `mb_stripos`        | 2              | `ext27.php.mb_stripos-number`        |
| php             | `mb_strripos`       | 2              | `ext27.php.mb_strripos-number`       |
| php             | `grapheme_strlen`   | 1              | `ext27.php.grapheme_strlen-number`   |
| php             | `grapheme_strpos`   | 2              | `ext27.php.grapheme_strpos-number`   |
| php             | `grapheme_stripos`  | 2              | `ext27.php.grapheme_stripos-number`  |
| php             | `grapheme_strripos` | 2              | `ext27.php.grapheme_strripos-number` |

The analyzer retains tagged findings. Tests deduplicate Go tag IDs because baseline Go subexpressions may repeat tags. Exact expected sets are checked; unexpected tags cannot pass. Ignored returns, wrong arities, wrong receiver types and wrong sink contexts must remain unmitigated. No runtime services or sensitive fixture calls are executed.

引擎保留带标签的告警；测试对 Go 标签 ID 去重后核对精确集合，避免基线子表达式重复传播导致计数误差。忽略返回值、错误参数数、错误接收者和错误上下文不得获得净化标签。所有样例仅交给静态分析器，不执行数据库、文档脚本、文件系统或系统配置调用。

## Global identity audit / 全局去重

The harness reads every tracked baseline JSON and every added/modified/renamed JSON version across all PR1–PR89 commits using Git diff-tree (AMR, rename detection) and cat-file batch reads. It recursively extracts configs including nested fixtures. Malformed JSON remains counted and content-hashed; commits with no JSON changes still have audit rows. PR91 and PR92, when present, are read-only scans of tracked and nonignored untracked JSON.

审计读取基线全部跟踪 JSON，并从每个清单提交的真实 Git 差异提取新增、修改或重命名的 JSON 目标版本，不依赖清单中的文件列表。嵌套配置和样例全部纳入；畸形 JSON 保留计数与内容哈希；无 JSON 变更的提交仍有审计行。PR91/PR92 存在时只读扫描跟踪及未忽略的 JSON。

Each new rule must be disjoint under (kind, fsig), (calleeType || "", fsig), ('source', path) and sanitizer id. Internal duplicates and historical collisions are rejected, including cross-kind receiver reuse. Historical duplicates are tolerated. Live mode scans all manifest entries, including later additions, and must reproduce the complete snapshot rows and projections.

每条新规则检查种类/签名、接收者/签名、来源路径及净化 ID 的投影；批内及新增历史冲突全部拒绝。改变接收者不能绕过同种签名检查，改变种类也不能绕过相同接收者签名检查。允许历史本身重复；实时审计须复现快照全部行及投影，并额外扫描后续清单条目。

| Audit / 审计                             | Value / 数值 |
| ---------------------------------------- | ------------ |
| Baseline + manifest rows / 基线及清单行  | 90           |
| JSON versions / JSON 版本                | 730          |
| RuleConfig-bearing versions / 含规则版本 | 129          |
| Historical projections / 历史投影        | 5348         |
| New rules / 新规则                       | 60           |
| New projections / 新投影                 | 132          |
| New collisions / 新冲突                  | 0            |

The portable gzip snapshot embeds all 90 audit rows and 5,348 historical projections. SHA-256 of decompressed bytes is `de47fc3e93fa8e38a26bf5d751ff506cf035b330ea0887afae8bfa2966d127c0`. Each row has independent content and identity digests; the union has its own digest. A missing manifest uses the verified snapshot. A present incomplete, unreadable or inconsistent manifest fails. Set `YASA_REQUIRE_ALL_REFERENCES=1` to require live history. Siblings are inspected in both modes.

便携 gzip 快照包含全部 90 行及 5,348 条历史投影；解压字节校验 SHA-256，各行内容及身份集合和整体集合分别保留摘要。仅清单缺失时回退；清单存在但不完整、不可读或不一致时失败。设置 YASA_REQUIRE_ALL_REFERENCES=1 强制实时读取。两种模式都会扫描存在的兄弟目录。

Overrides / 可覆盖路径: `YASA_PR90_MANIFEST`, `YASA_PR90_REPOSITORY`, `YASA_BASELINE_ROOT`, `YASA_PR90_PR91_ROOT`, `YASA_PR90_PR92_ROOT`. Defaults are relative to this checkout. No personal paths are committed.

## Reproduction / 复现

Install the project's dependencies and run from this checkout's root:

```powershell
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
npx.cmd prettier --check resource/example-rule-config/rule_config_go_extended_ext27.json resource/example-rule-config/rule_config_php_extended_ext27.json test/rules-basic-handler/test-extended-go-php-ruleconfigs-batch27.ts docs/guide/extended-go-php-ruleconfigs-batch27.md
$env:YASA_PR90_LINUX_RUNTIME_TAR = 'path/to/linux-runtime.tar.gz'
node --require tsx/cjs -e "const Mocha=require('mocha');const m=new Mocha({reporter:'dot',timeout:780000});m.addFile('test/rules-basic-handler/test-extended-go-php-ruleconfigs-batch27.ts');m.loadFiles();m.run(n=>process.exitCode=n?1:0)"
```

Windows runs PHP natively and invokes the complete Go/PHP matrix using programmatic Mocha in WSL. The trusted local runtime archive must contain Linux node_modules and tools/{node,esbuild,uast4go} at its root. The harness copies current source into private tmpfs, unpacks the archive, runs `chmod +x "$runtime/repo/tools/"*`, exports `NODE_PATH="$track_root/YASA-Engine/node_modules"`, `ESBUILD_BINARY_PATH="$runtime/repo/tools/esbuild"` and `YASA_UAST4GO="$runtime/repo/tools/uast4go"`. `trap cleanup EXIT` unmounts on success or failure and verifies cleanup. WSL needs mount permission and enough memory. Linux can run the same programmatic Mocha command directly with its native dependencies and YASA_UAST4GO.

Windows 原生运行 PHP，并在 WSL 私有 tmpfs 中用 Linux 原生依赖运行完整 Go/PHP 矩阵。压缩包需来自可信本地来源，含 node_modules 与 tools/{node,esbuild,uast4go}，禁止混用 Windows 原生模块。测试设置工具执行权限及上述环境变量；EXIT trap 在成功或失败时卸载并检查清理。需要挂载权限及足够内存。直接在 Linux 运行时设置原生解析器即可。

Fixtures contain benign symbolic input and are consumed only by the static analyzer. Go/PHP applications and sensitive API calls are never executed. Wrong-arity fixtures intentionally test matcher boundaries; they are not compiler or service interoperability checks. Controls include constants, reassignment, excluded arguments, secondary path operands, alternate source receivers, wrong contexts and ignored sanitizer returns.

样例仅用于静态分析，不执行 Go/PHP 应用，不实际执行文件、挂载、数据库或命令操作。错误参数数是匹配器反例，不表示通过语言编译或外部服务互操作验证。测试覆盖全部 60 条规则，另有常量、重赋值、非敏感参数、第二路径、错误接收者、错误上下文及忽略返回值等对照。

Artifacts are isolated below `report/pr90-validation-artifacts`; WSL results are copied back before unmount. Loader configuration and sanitizer singleton state are restored after tests.

测试产物隔离保存在 report/pr90-validation-artifacts，WSL 卸载前复制结果；测试结束后恢复规则加载器、配置与净化缓存状态。
