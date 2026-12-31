# Extended Go and PHP RuleConfig packs, batch 33 / Go 与 PHP 扩展规则集第 33 批

This opt-in pack adds **60 rules**: each language has 6 return-value sources, 18 argument-specific sinks and 6 contextual `FunctionCallSanitizer` rules. It uses the existing `taint_flow_go_input` and `taint_flow_php_input` checkers. The change adds four files and changes no engine, registry or existing configuration.

本批提供 60 条按需启用的规则：每种语言包含 6 条返回值来源、18 条指定参数汇点和 6 条上下文净化标签规则。使用现有 Go/PHP 输入污点检查器，仅新增四个文件，不修改引擎、注册表或原有配置。

## Loading / 加载

Choose `resource/example-rule-config/rule_config_go_extended_ext33.json` or `resource/example-rule-config/rule_config_php_extended_ext33.json` as `--ruleConfigFile`. Set the matching language/analyzer and checker in a private CLI config; enable `loadExternalRule`, disable `loadDefaultRule`, and include the existing `sanitizer` checker to collect return tags. For example:

通过 `--ruleConfigFile` 指定对应 JSON，在独立 CLI 配置中选择语言、分析器和检查器。启用外部规则，关闭默认规则，并加入已有 `sanitizer` 检查器收集返回值标签。示例：

```json
{
  "language": "php",
  "analyzer": "PhpAnalyzer",
  "checkerIds": ["taint_flow_php_input", "sanitizer"],
  "checkerPackIds": [],
  "loadDefaultRule": false,
  "loadExternalRule": true
}
```

The packs intentionally remain outside the default registry. Go needs a native `uast4go` parser; PHP uses the installed project parser. The tests invoke the real analyzer, but never execute fixture applications or connect to databases, SSH or FTP servers.

规则集不自动加入默认注册表。Go 需要原生 `uast4go`；PHP 使用项目解析器。测试运行真实分析器，但不执行样例应用，也不连接数据库、SSH 或 FTP 服务。

## Inventory / 规则清单

Arguments are zero-based. Sources model the complete return value. Sanitizer rows specify exact call arity; all use input argument 0 and the return-value scenario `SANITIZER.FILTER_BY_FUNCTIONCALL`.

参数从 0 开始编号。来源标记完整返回值；净化器列给出精确调用参数数，均读取参数 0，并仅标记返回值。

### Go

| Kind / 种类 | Signature / 签名                                  | Args or arity / 参数或参数数 | Context / 上下文             |
| ----------- | ------------------------------------------------- | ---------------------------- | ---------------------------- |
| sources     | `echo.Context.RealIP`                             | return / 返回值              | `request / 请求`             |
| sources     | `echo.Context.QueryParams`                        | return / 返回值              | `request / 请求`             |
| sources     | `echo.Context.FormParams`                         | return / 返回值              | `request / 请求`             |
| sources     | `echo.Context.ParamValues`                        | return / 返回值              | `request / 请求`             |
| sources     | `echo.Context.Request`                            | return / 返回值              | `request / 请求`             |
| sources     | `echo.Context.MultipartForm`                      | return / 返回值              | `request / 请求`             |
| sinks       | `*gdb.Core.DoSelect`                              | 2                            | `GoSqlExpression`            |
| sinks       | `github.com/gogf/gf/v2/os/gfile.OpenWithFlag`     | 0                            | `GoFilesystemOpen`           |
| sinks       | `github.com/gogf/gf/v2/os/gfile.OpenWithFlagPerm` | 0                            | `GoFilesystemOpen`           |
| sinks       | `github.com/gogf/gf/v2/os/gfile.ReadLines`        | 0                            | `GoFilesystemRead`           |
| sinks       | `github.com/gogf/gf/v2/os/gfile.ReadLinesBytes`   | 0                            | `GoFilesystemRead`           |
| sinks       | `github.com/gogf/gf/v2/os/gfile.ScanDir`          | 0                            | `GoFilesystemRead`           |
| sinks       | `github.com/gogf/gf/v2/os/gfile.ScanDirFunc`      | 0                            | `GoFilesystemRead`           |
| sinks       | `github.com/gogf/gf/v2/os/gfile.ScanDirFile`      | 0                            | `GoFilesystemRead`           |
| sinks       | `github.com/gogf/gf/v2/os/gfile.ScanDirFileFunc`  | 0                            | `GoFilesystemRead`           |
| sinks       | `github.com/gogf/gf/v2/os/gfile.ReplaceFile`      | 2                            | `GoFilesystemWrite`          |
| sinks       | `github.com/gogf/gf/v2/os/gfile.ReplaceFileFunc`  | 1                            | `GoFilesystemWrite`          |
| sinks       | `github.com/gogf/gf/v2/os/gfile.ReplaceDir`       | 2                            | `GoFilesystemWrite`          |
| sinks       | `github.com/gogf/gf/v2/os/gfile.ReplaceDirFunc`   | 1                            | `GoFilesystemWrite`          |
| sinks       | `github.com/gogf/gf/v2/os/gfile.MTime`            | 0                            | `GoFilesystemAccess`         |
| sinks       | `github.com/spf13/afero.TempFile`                 | 1                            | `GoFilesystemWrite`          |
| sinks       | `github.com/spf13/afero.TempDir`                  | 1                            | `GoFilesystemWrite`          |
| sinks       | `github.com/spf13/afero.FileContainsBytes`        | 1                            | `GoFilesystemRead`           |
| sinks       | `github.com/spf13/afero.FileContainsAnyBytes`     | 1                            | `GoFilesystemRead`           |
| sanitizers  | `unicode.IsControl`                               | 1                            | `ext33.go.iscontrol-boolean` |
| sanitizers  | `unicode.IsGraphic`                               | 1                            | `ext33.go.isgraphic-boolean` |
| sanitizers  | `unicode.IsPrint`                                 | 1                            | `ext33.go.isprint-boolean`   |
| sanitizers  | `unicode.IsMark`                                  | 1                            | `ext33.go.ismark-boolean`    |
| sanitizers  | `unicode.IsUpper`                                 | 1                            | `ext33.go.isupper-boolean`   |
| sanitizers  | `unicode.IsLower`                                 | 1                            | `ext33.go.islower-boolean`   |

### PHP

| Kind / 种类 | Signature / 签名       | Args or arity / 参数或参数数 | Context / 上下文                |
| ----------- | ---------------------- | ---------------------------- | ------------------------------- |
| sources     | `request.getGet`       | return / 返回值              | `request / 请求`                |
| sources     | `request.getPostGet`   | return / 返回值              | `request / 请求`                |
| sources     | `request.getGetPost`   | return / 返回值              | `request / 请求`                |
| sources     | `request.getVar`       | return / 返回值              | `request / 请求`                |
| sources     | `request.getIPAddress` | return / 返回值              | `request / 请求`                |
| sources     | `request.getUserAgent` | return / 返回值              | `request / 请求`                |
| sinks       | `cubrid_query`         | 0                            | `PhpSqlExpression`              |
| sinks       | `odbc_do`              | 1                            | `PhpSqlExpression`              |
| sinks       | `ssh2_sftp_mkdir`      | 1                            | `PhpFilesystemWrite`            |
| sinks       | `ssh2_sftp_unlink`     | 1                            | `PhpFilesystemDelete`           |
| sinks       | `ssh2_sftp_rename`     | 1, 2                         | `PhpFilesystemRename`           |
| sinks       | `ssh2_sftp_rmdir`      | 1                            | `PhpFilesystemDelete`           |
| sinks       | `ssh2_sftp_chmod`      | 1                            | `PhpFilesystemPermission`       |
| sinks       | `ssh2_sftp_readlink`   | 1                            | `PhpFilesystemAccess`           |
| sinks       | `ssh2_sftp_symlink`    | 1, 2                         | `PhpFilesystemLink`             |
| sinks       | `ssh2_sftp_stat`       | 1                            | `PhpFilesystemAccess`           |
| sinks       | `ssh2_sftp_lstat`      | 1                            | `PhpFilesystemAccess`           |
| sinks       | `ssh2_sftp_realpath`   | 1                            | `PhpFilesystemAccess`           |
| sinks       | `ssh2_scp_recv`        | 1, 2                         | `PhpFilesystemCopy`             |
| sinks       | `ssh2_scp_send`        | 1, 2                         | `PhpFilesystemCopy`             |
| sinks       | `ssh2_tunnel`          | 1                            | `PhpNetworkEndpoint`            |
| sinks       | `ftp_site`             | 1                            | `PhpServerCommand`              |
| sinks       | `ftp_mlsd`             | 1                            | `PhpFilesystemRead`             |
| sinks       | `ftp_raw`              | 1                            | `PhpServerCommand`              |
| sanitizers  | `ctype_cntrl`          | 1                            | `ext33.php.ctype_cntrl-boolean` |
| sanitizers  | `ctype_graph`          | 1                            | `ext33.php.ctype_graph-boolean` |
| sanitizers  | `ctype_lower`          | 1                            | `ext33.php.ctype_lower-boolean` |
| sanitizers  | `ctype_print`          | 1                            | `ext33.php.ctype_print-boolean` |
| sanitizers  | `ctype_punct`          | 1                            | `ext33.php.ctype_punct-boolean` |
| sanitizers  | `ctype_upper`          | 1                            | `ext33.php.ctype_upper-boolean` |

## Source boundaries / 来源边界

[Echo Context](https://pkg.go.dev/github.com/labstack/echo/v4#Context) models request-derived IP, query/form values, route parameter values, the raw request and multipart form. `RealIP` depends on deployment proxy trust. Aggregate return taint is deliberately conservative; route parameter **values**, rather than router-defined names, are sources.

Echo 来源覆盖客户端 IP、查询/表单、路由参数值、原始请求和 multipart 表单。IP 可信度取决于代理配置；集合返回值采用保守整体污点，不将路由器定义的参数名视为请求输入。

[CodeIgniter IncomingRequest](https://codeigniter4.github.io/userguide/incoming/incomingrequest.html) covers GET access, GET/POST precedence helpers, generic input, IP and user agent. These rules assume unfiltered calls. They match the `request` variable path used by the PHP analyzer; they do not enforce the runtime class. Renamed/aliased receivers or project filters need project-specific adaptation.

CodeIgniter 来源覆盖 GET、GET/POST 优先级访问器、通用输入、IP 和 User-Agent，假定未额外过滤。PHP 匹配器使用 `request` 变量路径，不能保证运行时类身份；接收者改名、别名及项目过滤器需要另行适配。

## Sink boundaries / 汇点边界

[GoFrame gdb](https://pkg.go.dev/github.com/gogf/gf/v2/database/gdb#Core.DoSelect) checks only the SQL text at slot 2 of `DoSelect`; context, link and bound values are excluded. [gfile](https://pkg.go.dev/github.com/gogf/gf/v2/os/gfile) checks open/read/scan/replacement paths, excluding replacement text and scan patterns. `MTime` is a metadata access review cue. [Afero](https://pkg.go.dev/github.com/spf13/afero) checks temporary-file directories and file-content probe paths, excluding filesystem handles, prefixes and search bytes. Library receiver/module qualifiers are required.

Go 数据库汇点仅检查 `DoSelect` 参数 2 的 SQL 文本，排除上下文、连接与绑定值。gfile 检查打开、读取、扫描和替换目标路径，不检查替换文本或扫描模式；`MTime` 是元数据访问审查点。Afero 检查临时文件目录和内容探测路径，不检查文件系统句柄、前缀或搜索字节。规则限定库接收者或模块。

PHP checks SQL at slot 0 for [cubrid_query](https://www.php.net/manual/en/function.cubrid-query.php), and slot 1 for [odbc_do](https://www.php.net/manual/en/function.odbc-do.php), an `odbc_exec` alias. [SSH2](https://www.php.net/manual/en/ref.ssh2.php) rules cover remote paths, both rename/link operands, both local/remote SCP paths, and tunnel hosts. Permission modes, handles and tunnel ports are excluded. Realpath/stat calls are review cues for file disclosure or target authorization, not sanitizers.

PHP 的 CUBRID 查询检查参数 0，ODBC 别名查询检查参数 1。SSH2 覆盖远端路径、重命名/链接双路径、SCP 本地与远端路径、隧道主机；权限模式、句柄和隧道端口不在本批范围内。realpath/stat 是路径披露和目标授权审查点，不是净化器。

[ftp_mlsd](https://www.php.net/manual/en/function.ftp-mlsd.php) checks directory slot 1. [ftp_site](https://www.php.net/manual/en/function.ftp-site.php) and [ftp_raw](https://www.php.net/manual/en/function.ftp-raw.php) check server-command strings at slot 1; they are FTP command/authorization boundaries, not local shell execution. Extension availability depends on installation. Bare PHP sink signatures may also match same-named project methods.

FTP 目录列表检查参数 1；SITE 和原始命令检查参数 1 的服务器命令文本，属于 FTP 命令与授权边界，不能解释成本地 shell 执行。扩展可用性取决于安装情况；无类限定的 PHP 汇点也可能匹配项目同名方法。

## Contextual return tags / 上下文返回值标签

The six [Go Unicode predicates](https://pkg.go.dev/unicode) and six [PHP ctype predicates](https://www.php.net/manual/en/ref.ctype.php) return booleans. Only their transformed returns receive tags, accepted solely by `DoSelect` or `cubrid_query` respectively. A boolean formatted as an isolated SQL scalar cannot preserve the original input punctuation. These predicates do **not** validate the original string, sanitize branches, establish authorization or guarantee valid SQL. PHP false converts to an empty string, so even a tagged expression can be invalid SQL. Prefer parameterized queries.

Go Unicode 与 PHP ctype 谓词返回布尔值；仅转换结果获得标签，分别只在 `DoSelect` 与 `cubrid_query` 上下文中使用。布尔值作为独立 SQL 标量不会保留原输入标点，但这不代表验证了原字符串、净化了分支、具备授权或生成有效 SQL。PHP false 转成空字符串，带标签表达式仍可能是无效 SQL。实际开发应使用参数化查询。

Tagged findings remain visible. All IDs begin with `ext33.go.` or `ext33.php.` and all modeled calls have exact arity 1. Wrong contexts, ignored returns, wrong arities and Go receiver mismatches are regression controls. Go comparisons deduplicate propagated tag IDs with `[...new Set(tags)]`. The rune fixtures use the first byte solely to exercise taint propagation; they are not Unicode validation examples.

带标签告警仍保留。所有净化器使用独立 ext33 ID，精确参数数为 1。回归测试覆盖错误上下文、忽略返回值、错误参数数和 Go 接收者不匹配。Go 标签 ID 经集合去重后比较；rune 样例取首字节仅测试污点传播，不是 Unicode 验证实现。

The baseline Go analyzer can propagate a return tag into a finding that also contains raw input. The mixed-expression regression deliberately requires that finding to remain visible, while PHP leaves the corresponding mixed expression untagged. A tag is evidence of a transformed subexpression, not proof that every part of the sink argument is safe. Do not suppress mixed expressions merely because they carry a tag.

Go 基线可能将返回值标签传播到同时包含原始输入的告警；混合表达式回归明确要求告警继续可见，而对应 PHP 表达式保持无标签。标签只能证明存在转换后的子表达式，不能证明汇点参数的所有部分都安全，不能仅因出现标签而隐藏混合表达式告警。

## Global identity audit / 全局身份审计

The harness dynamically reads **all tracked baseline JSONs** plus **all added/modified/renamed JSON destination versions from every manifest commit**, using Git diffs and blob reads independently of manifest file lists. Nested RuleConfigs are traversed. Malformed JSON fixtures are counted and content-hashed. Every commit, including zero-JSON changes, gets an audit row. Existing historical duplicates are tolerated; each new rule must be disjoint from the union and other new rules under `(kind, fsig)`, `(calleeType, fsig)`, source-path and sanitizer-ID projections.

测试动态读取基线全部跟踪 JSON，以及清单每个提交新增、修改、重命名后的 JSON 目标版本。路径来自 Git 差异，内容来自提交 blob，不依赖清单文件列表；递归扫描嵌套规则。畸形 JSON 计数并计算内容摘要；无 JSON 变更的提交也保留审计行。允许历史内部已有重复，但新增规则必须在四种身份投影上与历史及本批其他规则不相交。

| Audit / 审计                                   | Value / 数值 |
| ---------------------------------------------- | ------------ |
| Baseline + PR1–PR95 rows / 审计行              | 96           |
| JSON versions / JSON 版本                      | 740          |
| RuleConfig-bearing versions / 含规则版本       | 139          |
| Historical identity projections / 历史身份投影 | 5,996        |
| New rules / 新规则                             | 60           |
| New projections / 新投影                       | 132          |
| New collisions / 新冲突                        | 0            |

When the manifest is absent, the embedded portable gzip snapshot supplies all 96 rows and 5,996 projections. SHA-256 of its decompressed bytes is `fc4fe1c6beee164a43ff3484407566f2e7b4be2bdc734c745bcb2f1f6f34c66f`. Row content hashes, row projection hashes and the union digest are checked. A present but incomplete/unreadable/inconsistent manifest fails. `YASA_REQUIRE_ALL_REFERENCES=1` requires live history. Both live and fallback modes additionally scan existing PR96/PR98 sibling worktrees read-only, including nonignored untracked JSON. Sibling state is dynamic and is not asserted to be part of the frozen historical snapshot.

清单缺失时使用内嵌 gzip 快照，包含完整 96 行及 5,996 个投影，解压字节按上述 SHA-256 校验；同时校验每行内容、投影和整体摘要。清单存在但不完整、不可读或不一致时失败。可通过环境变量强制实时模式。两种模式都只读扫描存在的 PR96/PR98 兄弟工作树及其未忽略的新 JSON；兄弟状态动态变化，不视为固定历史快照的一部分。

Path overrides / 路径覆盖：`YASA_PR97_MANIFEST`, `YASA_PR97_REPOSITORY`, `YASA_BASELINE_ROOT`, `YASA_PR97_PR96_ROOT`, `YASA_PR97_PR98_ROOT`. Defaults are checkout-relative; there are no personal absolute paths.

## Reproduction / 复现

From the checkout root, with dependencies installed / 安装依赖后，在仓库根目录执行：

```powershell
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
npx.cmd prettier --check resource/example-rule-config/rule_config_go_extended_ext33.json resource/example-rule-config/rule_config_php_extended_ext33.json test/rules-basic-handler/test-extended-go-php-ruleconfigs-batch33.ts docs/guide/extended-go-php-ruleconfigs-batch33.md
$env:YASA_PR97_LINUX_RUNTIME_TAR = 'path/to/linux-runtime.tar.gz'
$env:YASA_REQUIRE_ALL_REFERENCES = '1'
node --require tsx/cjs -e "const Mocha=require('mocha');const m=new Mocha({reporter:'dot',timeout:780000});m.addFile('test/rules-basic-handler/test-extended-go-php-ruleconfigs-batch33.ts');m.loadFiles();m.run(n=>process.exitCode=n?1:0)"
```

Windows runs PHP natively and starts the full Go/PHP programmatic Mocha matrix in WSL. The trusted local archive must contain Linux `node_modules` and `tools/{node,esbuild,uast4go}` at its root. The harness unpacks it into private tmpfs, applies `chmod +x "$runtime/repo/tools/"*`, and exports `NODE_PATH="$track_root/YASA-Engine/node_modules"`, `ESBUILD_BINARY_PATH="$runtime/repo/tools/esbuild"`, and `YASA_UAST4GO="$runtime/repo/tools/uast4go"`. `trap cleanup EXIT` unmounts on success or failure. WSL needs mount permission; native Linux runs use the same Mocha call with Linux dependencies and `YASA_UAST4GO` configured.

Windows 原生运行 PHP，并在 WSL 中执行完整 Go/PHP 矩阵。可信本地压缩包须包含 Linux 依赖及三个工具；测试在私有 tmpfs 解包，设置执行权限和上述变量，成功或失败均通过 EXIT trap 卸载。WSL 需具备挂载权限；原生 Linux 使用同一 Mocha 调用并配置本地依赖及解析器。

The matrix verifies SARIF 2.1.0, exact source/sink locations and snippets, all configured sinks, sources and sanitizer tags, constants/reassignment, excluded arguments and secondary path operands. It repeats scans with sources removed (zero findings) and sanitizers removed (same finding sites, no tags). Invalid-arity fixtures test matching, not compilation or extension interoperability. Reports live only under `report/pr97-validation-artifacts`; WSL results are copied back before unmount. Loader/configuration/sanitizer state is restored after the suite.

测试核对 SARIF 版本、精确来源/汇点位置和片段、全部规则、常量/重赋值、排除参数及双路径操作；移除来源时告警归零，移除净化器时位置集合保持且无标签。错误参数数样例仅测试匹配边界，不代表编译或扩展互操作验证。报告隔离在上述目录，WSL 卸载前复制结果，并在套件结束时恢复加载器、配置和净化器状态。
