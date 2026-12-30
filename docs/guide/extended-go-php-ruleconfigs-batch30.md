# Extended Go/PHP RuleConfigs, batch 30 / Go 与 PHP 扩展规则第 30 批

This opt-in pair adds 60 rules: each language has six return-value sources, eighteen argument-sensitive sinks, and six contextual `FunctionCallSanitizer` rules. The checker IDs are `taint_flow_go_input` and `taint_flow_php_input`. Existing registries and default packs are unchanged. Select the relevant JSON with `--ruleConfigFile`; enable the language checker and `sanitizer`, and use `loadExternalRule: true`. To reproduce the isolated tests, also use `loadDefaultRule: false`.

本批为按需加载的两个规则包，共 60 条：每种语言含 6 条返回值来源、18 条指定参数汇点、6 条上下文函数净化规则。使用 `--ruleConfigFile` 选择相应 JSON，并启用语言检查器和 `sanitizer`。现有注册表及默认规则不变；独立复现时关闭默认规则，开启外部规则。

## Sources / 污点来源

Go models `*fiber.Ctx` in [Fiber v2](https://docs.gofiber.io/v2.x/api/ctx/). Hostname and subdomains derive from request host metadata. The four Accepts helpers conservatively model client-influenced negotiation: their result is selected from application-provided offers, not an arbitrary client string. Projects with a strict, trusted offer list can narrow these source rules. These models do not establish host authorization or proxy trust.

Go 建模 Fiber v2 的 `*fiber.Ctx`。主机名和子域来源于请求元数据；四个 Accepts 方法的返回值从应用提供的候选项中选择，客户端影响选择，但不能直接生成任意字符串。因此这是保守的协商来源模型；候选项严格受控时，项目可收窄规则。来源标记不代表完成主机授权或代理信任验证。

PHP uses variable-qualified `request.*` signatures for [Slim 3 request helpers](https://www.slimframework.com/docs/v3/objects/request.html). The receiver variable must be named `$request`; methods on `$trusted` do not match. These are signature models, not framework entrypoint registration or class-identity guarantees. Header-derived media types/parameters/charsets/lengths and individual body/cookie parameters are modeled. Numeric length is intentionally conservative taint metadata.

PHP 使用变量限定的 `request.*` 签名建模 Slim 3 请求辅助方法，接收变量须为 `$request`，`$trusted` 不匹配。这些规则不新增框架入口点，也不保证接收对象的类身份。来源覆盖媒体类型、参数、字符集、长度及单个请求体/ cookie 参数；数值长度仍保守保留来源属性。

### GO inventory / ????

| Kind / ??  | Signature / ??                                           | Args or arity / ????? | Context / ???               |
| ---------- | -------------------------------------------------------- | --------------------- | --------------------------- |
| sources    | `*fiber.Ctx.Hostname`                                    | return / ???          | `request / ??`              |
| sources    | `*fiber.Ctx.Subdomains`                                  | return / ???          | `request / ??`              |
| sources    | `*fiber.Ctx.Accepts`                                     | return / ???          | `request / ??`              |
| sources    | `*fiber.Ctx.AcceptsCharsets`                             | return / ???          | `request / ??`              |
| sources    | `*fiber.Ctx.AcceptsEncodings`                            | return / ???          | `request / ??`              |
| sources    | `*fiber.Ctx.AcceptsLanguages`                            | return / ???          | `request / ??`              |
| sinks      | `*sqlx.DB.PreparexContext`                               | 1                     | `GoSqlExpression`           |
| sinks      | `github.com/gogf/gf/v2/os/gfile.GetContents`             | 0                     | `GoFilesystemRead`          |
| sinks      | `github.com/gogf/gf/v2/os/gfile.GetBytes`                | 0                     | `GoFilesystemRead`          |
| sinks      | `github.com/gogf/gf/v2/os/gfile.GetContentsWithCache`    | 0                     | `GoFilesystemRead`          |
| sinks      | `github.com/gogf/gf/v2/os/gfile.GetBytesWithCache`       | 0                     | `GoFilesystemRead`          |
| sinks      | `github.com/gogf/gf/v2/os/gfile.PutContents`             | 0                     | `GoFilesystemWrite`         |
| sinks      | `github.com/gogf/gf/v2/os/gfile.PutContentsAppend`       | 0                     | `GoFilesystemWrite`         |
| sinks      | `github.com/gogf/gf/v2/os/gfile.PutBytes`                | 0                     | `GoFilesystemWrite`         |
| sinks      | `github.com/gogf/gf/v2/os/gfile.PutBytesAppend`          | 0                     | `GoFilesystemWrite`         |
| sinks      | `github.com/gogf/gf/v2/os/gfile.CopyFile`                | 0, 1                  | `GoFilesystemCopy`          |
| sinks      | `github.com/gogf/gf/v2/os/gfile.CopyDir`                 | 0, 1                  | `GoFilesystemCopy`          |
| sinks      | `github.com/gogf/gf/v2/os/gfile.IsFile`                  | 0                     | `GoFilesystemAccess`        |
| sinks      | `github.com/gogf/gf/v2/os/gfile.IsReadable`              | 0                     | `GoFilesystemAccess`        |
| sinks      | `github.com/gogf/gf/v2/os/gfile.IsWritable`              | 0                     | `GoFilesystemAccess`        |
| sinks      | `github.com/gogf/gf/v2/os/gfile.Exists`                  | 0                     | `GoFilesystemAccess`        |
| sinks      | `github.com/gogf/gf/v2/os/gfile.Size`                    | 0                     | `GoFilesystemAccess`        |
| sinks      | `github.com/gogf/gf/v2/os/gfile.RealPath`                | 0                     | `GoFilesystemAccess`        |
| sinks      | `github.com/gogf/gf/v2/os/gfile.GetNextCharOffsetByPath` | 0                     | `GoFilesystemRead`          |
| sanitizers | `unicode.IsDigit`                                        | 1                     | `ext30.go.isdigit-boolean`  |
| sanitizers | `unicode.IsLetter`                                       | 1                     | `ext30.go.isletter-boolean` |
| sanitizers | `unicode.IsNumber`                                       | 1                     | `ext30.go.isnumber-boolean` |
| sanitizers | `unicode.IsSpace`                                        | 1                     | `ext30.go.isspace-boolean`  |
| sanitizers | `unicode.IsPunct`                                        | 1                     | `ext30.go.ispunct-boolean`  |
| sanitizers | `unicode.IsSymbol`                                       | 1                     | `ext30.go.issymbol-boolean` |

### PHP inventory / ????

| Kind / ??  | Signature / ??               | Args or arity / ????? | Context / ???                |
| ---------- | ---------------------------- | --------------------- | ---------------------------- |
| sources    | `request.getMediaType`       | return / ???          | `request / ??`               |
| sources    | `request.getContentCharset`  | return / ???          | `request / ??`               |
| sources    | `request.getContentLength`   | return / ???          | `request / ??`               |
| sources    | `request.getMediaTypeParams` | return / ???          | `request / ??`               |
| sources    | `request.getParsedBodyParam` | return / ???          | `request / ??`               |
| sources    | `request.getCookieParam`     | return / ???          | `request / ??`               |
| sinks      | `cubrid_execute`             | 1                     | `PhpSqlExpression`           |
| sinks      | `cubrid_prepare`             | 1                     | `PhpSqlExpression`           |
| sinks      | `cubrid_unbuffered_query`    | 0                     | `PhpSqlExpression`           |
| sinks      | `dio_open`                   | 0                     | `PhpFilesystemOpen`          |
| sinks      | `mailparse_msg_parse_file`   | 0                     | `PhpMailReadPath`            |
| sinks      | `ldap_rename`                | 1, 2, 3               | `PhpLdapDistinguishedName`   |
| sinks      | `ldap_delete`                | 1                     | `PhpLdapDistinguishedName`   |
| sinks      | `snmpget`                    | 0                     | `PhpNetworkEndpoint`         |
| sinks      | `snmpwalk`                   | 0                     | `PhpNetworkEndpoint`         |
| sinks      | `snmpset`                    | 0                     | `PhpNetworkEndpoint`         |
| sinks      | `snmp2_get`                  | 0                     | `PhpNetworkEndpoint`         |
| sinks      | `snmp2_walk`                 | 0                     | `PhpNetworkEndpoint`         |
| sinks      | `snmp2_set`                  | 0                     | `PhpNetworkEndpoint`         |
| sinks      | `snmp3_get`                  | 0                     | `PhpNetworkEndpoint`         |
| sinks      | `snmp3_walk`                 | 0                     | `PhpNetworkEndpoint`         |
| sinks      | `snmp3_set`                  | 0                     | `PhpNetworkEndpoint`         |
| sinks      | `yaml_emit_file`             | 0                     | `PhpFilesystemWrite`         |
| sinks      | `stream_socket_sendto`       | 3                     | `PhpNetworkEndpoint`         |
| sanitizers | `md5`                        | 1                     | `ext30.php.md5-scalar`       |
| sanitizers | `sha1`                       | 1                     | `ext30.php.sha1-scalar`      |
| sanitizers | `crc32`                      | 1                     | `ext30.php.crc32-scalar`     |
| sanitizers | `soundex`                    | 1                     | `ext30.php.soundex-scalar`   |
| sanitizers | `metaphone`                  | 1                     | `ext30.php.metaphone-scalar` |
| sanitizers | `mb_ord`                     | 1                     | `ext30.php.mb_ord-scalar`    |

## Sink semantics / 汇点语义

Go SQL preparation checks only the SQL string, excluding context objects. Prepared statements still require trusted SQL structure and separate bound values. [GoFrame gfile](https://pkg.go.dev/github.com/gogf/gf/v2/os/gfile) rules check filesystem paths, including both copy operands, and exclude file contents, cache durations, search characters and offsets. Existence, permission, size and real-path probes are review cues for path disclosure or later authorization decisions; they do not all write files. `RealPath` checks existence and is deliberately a sink, not a sanitizer. The SQL signature and parameter order follow [sqlx](https://pkg.go.dev/github.com/jmoiron/sqlx).

Go SQL 预处理仅检查 SQL 文本，不检查上下文对象；仍需可信 SQL 结构和独立绑定值。gfile 规则仅检查路径，复制操作同时覆盖源路径和目标路径，排除文件内容、缓存时长、字符与偏移量。存在性、权限、大小及真实路径探测是路径披露或后续授权逻辑的审查点，不应都解释为任意写文件。`RealPath` 检查存在性，故建模为汇点而非净化器。

PHP [CUBRID](https://www.php.net/manual/extensions/ref.cubrid.php) checks SQL at slot 1 for explicit-connection `cubrid_execute` / `cubrid_prepare`, and slot 0 for `cubrid_unbuffered_query`. The prepared-request overload of `cubrid_execute` has no SQL string at slot 1; review overload usage before enabling this coarse signature model. Direct I/O, mailparse and YAML rules check filenames. [LDAP rename](https://www.php.net/manual/en/function.ldap-rename.php) checks the existing DN, new RDN and new parent; delete checks the DN. These are directory target/authorization cues, not LDAP filter-string models.

PHP CUBRID 的显式连接形式 SQL 参数为 1，非缓冲查询 SQL 参数为 0。`cubrid_execute` 的已预处理请求句柄重载在参数 1 处没有 SQL 文本，因此需结合项目用法审查粗粒度签名模型。Direct I/O、mailparse、YAML 检查文件名。LDAP 重命名检查旧 DN、新 RDN 和新父 DN，删除检查目标 DN；这是目录目标/授权审查，不是 LDAP 搜索过滤器模型。

[SNMP](https://www.php.net/manual/en/ref.snmp.php) rules cover host slot 0 for v1, v2c and v3 get/walk/set calls. They flag input-controlled destinations; community strings, credentials, OIDs and set values are excluded. [stream_socket_sendto](https://www.php.net/manual/en/function.stream-socket-sendto.php) checks the optional destination address at slot 3, excluding socket handles and payload bytes. All extension APIs require the corresponding installed extension and version. Bare PHP sink fsigs may also match same-named project methods.

SNMP 规则检查 v1/v2c/v3 get/walk/set 的参数 0，即输入控制的网络目标；community、凭证、OID 和写入值不在本批目标中。`stream_socket_sendto` 仅检查参数 3 的可选目的地址，不检查 socket 句柄或数据。扩展 API 受实际安装扩展及版本约束；无接收者限定的 PHP 汇点签名也可能匹配项目同名方法。

## Contextual return tags / 上下文返回值标签

Go's six [Unicode predicates](https://pkg.go.dev/unicode) return booleans. Only the return value, formatted as a standalone true/false SQL token, receives a contextual tag accepted by `PreparexContext`. The predicate does not validate the input string or its containing branch. Fixtures access the first byte only to supply a tainted rune to the matcher; the snippets are static analysis inputs, not executable Unicode validation examples.

Go 六个 Unicode 谓词返回布尔值，仅返回值获得标签，作为独立 true/false SQL token 时由 `PreparexContext` 接受。原字符串及条件分支输入不会被净化。样例取首字节仅为匹配器提供带污点 rune，不能用作运行时 Unicode 验证代码。

PHP accepts one-argument `md5` / `sha1` hexadecimal output, `crc32` integer output, `soundex` / `metaphone` phonetic output and `mb_ord` code point/false only at `cubrid_execute`. These scalar transformations remove SQL punctuation from the original input, but do not guarantee valid SQL, correct business meaning, authorization, or cryptographic security. An identifier-like result can still change query semantics. Binary digest overloads, non-SQL contexts and concatenated raw input require separate review; exact arity prevents tagging `md5($input, true)` and `sha1($input, true)`. See the PHP manuals for [md5](https://www.php.net/manual/en/function.md5.php), [sha1](https://www.php.net/manual/en/function.sha1.php), [crc32](https://www.php.net/manual/en/function.crc32.php), [soundex](https://www.php.net/manual/en/function.soundex.php), [metaphone](https://www.php.net/manual/en/function.metaphone.php), and [mb_ord](https://www.php.net/manual/en/function.mb-ord.php).

PHP 仅在 `cubrid_execute` 接受单参数摘要的十六进制输出、CRC32 整数、语音编码及字符码点/false。转换限制原始 SQL 标点，但不保证 SQL 有效、业务语义正确、授权或密码学安全；类似标识符的输出仍可改变查询语义。二进制摘要重载、其他汇点及拼接原始输入需单独审查；精确参数数避免为 `md5($input, true)`、`sha1($input, true)` 打标签。

Tagged findings remain visible. Every sanitizer has an `ext30.go.*` or `ext30.php.*` ID, exact arity, `args: ["0"]`, and `SANITIZER.FILTER_BY_FUNCTIONCALL`. Tests compare deduplicated Go tag sets (`[...new Set(tags)]`) because baseline subexpressions can propagate the same tag repeatedly. Wrong contexts, ignored returns, wrong arities and wrong receiver types must remain untagged.

带标签的告警仍保留。每条净化规则具有独立 ext30 ID、精确参数数和返回值过滤场景。Go 基线子表达式可能重复传播同一标签，测试对 ID 集合去重后核对精确期望。错误上下文、忽略返回值、错误参数数及接收者反例必须保持无标签。

## Complete identity audit / 完整身份审计

The harness dynamically reads all tracked JSONs in `worktrees/baseline` and every added, modified or renamed JSON destination version in every PR1–PR93 manifest commit. It derives paths with `git diff-tree -M --diff-filter=AMR` and reads blobs with `git cat-file --batch`, independently of manifest file lists. Nested fixtures are recursively inspected. Malformed JSON is counted and content-hashed; zero-JSON commits still receive rows. A present PR95 sibling is scanned read-only for tracked and nonignored untracked JSON in both live and fallback modes.

测试动态读取基线全部跟踪 JSON，以及清单 PR1–PR93 各提交新增、修改、重命名目标的全部 JSON 版本。路径取自真实 Git 差异，不依赖清单文件列表；递归纳入嵌套样例。畸形 JSON 计数并计算内容摘要；无 JSON 变更的提交也有审计行。存在 PR95 时，两种模式均只读扫描其跟踪和未忽略的新 JSON。

Each new identity must be disjoint under `(kind, fsig)`, `(calleeType || "", fsig)`, source path and sanitizer ID. The receiver projection crosses rule kinds, and changing receiver cannot bypass the same-kind fsig guard. Historical duplicates are tolerated; any new collision fails. Live mode scans all manifest entries, including future additions, and checks every recorded historical row and projection against the embedded snapshot.

新增规则必须在种类/签名、接收者/签名、来源路径和净化 ID 四种投影上与历史及批内其他规则不相交。接收者投影跨规则种类检查；修改接收者不能绕过同种签名检查。历史已有重复可保留，新增冲突则失败。实时模式读取清单全部条目并逐行校验快照记录和投影，也会纳入后续新增清单项。

| Audit / 审计                             | Value / 数值 |
| ---------------------------------------- | ------------ |
| Baseline + PR1–PR93 rows / 审计行        | 94           |
| JSON versions / JSON 版本                | 736          |
| RuleConfig-bearing versions / 含规则版本 | 135          |
| Historical projections / 历史投影        | 5,732        |
| New rules / 新规则                       | 60           |
| New projections / 新投影                 | 132          |
| New collisions / 新冲突                  | 0            |

The portable gzip snapshot contains all 94 rows and 5,732 projections. SHA-256 of the decompressed bytes is `eca9aaa4e578764e923e049e566a25dd4011d38c0dea7d06d97bd3159c08428e`. It also records manifest SHA-256, per-row content/projection hashes, and the union hash. Only a missing manifest triggers fallback. A present unreadable, incomplete or inconsistent manifest fails. `YASA_REQUIRE_ALL_REFERENCES=1` requires live history.

便携 gzip 快照含全部 94 行和 5,732 条投影，解压后按上述 SHA-256 校验；另记录清单、每行内容/投影及整体投影摘要。仅缺失清单才允许回退；存在但不可读、不完整或不一致时失败。设置 `YASA_REQUIRE_ALL_REFERENCES=1` 强制读取实时历史。

Path overrides / 路径覆盖：`YASA_PR94_MANIFEST`, `YASA_PR94_REPOSITORY`, `YASA_BASELINE_ROOT`, `YASA_PR94_PR95_ROOT`. Defaults are checkout-relative; committed files contain no personal absolute paths.

## Reproduction / 复现

Install project dependencies, then run from the checkout root / 安装项目依赖后在仓库根目录执行：

```powershell
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
npx.cmd prettier --check resource/example-rule-config/rule_config_go_extended_ext30.json resource/example-rule-config/rule_config_php_extended_ext30.json test/rules-basic-handler/test-extended-go-php-ruleconfigs-batch30.ts docs/guide/extended-go-php-ruleconfigs-batch30.md
$env:YASA_PR94_LINUX_RUNTIME_TAR = 'path/to/linux-runtime.tar.gz'
$env:YASA_REQUIRE_ALL_REFERENCES = '1'
node --require tsx/cjs -e "const Mocha=require('mocha');const m=new Mocha({reporter:'dot',timeout:780000});m.addFile('test/rules-basic-handler/test-extended-go-php-ruleconfigs-batch30.ts');m.loadFiles();m.run(n=>process.exitCode=n?1:0)"
```

Windows runs PHP natively and invokes the entire Go/PHP matrix through programmatic Mocha in WSL. Set `YASA_PR94_LINUX_RUNTIME_TAR` to a trusted local archive containing Linux `node_modules` and `tools/{node,esbuild,uast4go}` at its root. The harness copies current source into private tmpfs, unpacks the archive, runs `chmod +x "$runtime/repo/tools/"*`, and exports `NODE_PATH="$track_root/YASA-Engine/node_modules"`, `ESBUILD_BINARY_PATH="$runtime/repo/tools/esbuild"`, and `YASA_UAST4GO="$runtime/repo/tools/uast4go"`. `trap cleanup EXIT` unmounts on success or failure and verifies removal. WSL must permit tmpfs mounts. Direct Linux runs use the same Mocha invocation with native dependencies and `YASA_UAST4GO` configured.

Windows 原生运行 PHP，并在 WSL 中以程序化 Mocha 运行完整 Go/PHP 矩阵。压缩包必须包含 Linux 原生依赖及三个工具，不能混用 Windows 原生模块。测试在私有 tmpfs 中解包、设置执行权限和上述环境变量；EXIT trap 在成功或失败时卸载并检查清理，需允许 tmpfs 挂载。直接在 Linux 运行时设置原生依赖和解析器路径即可。

The matrix checks all 60 rules through real analyzer CLI runs and SARIF 2.1.0, plus constant/reassignment controls, excluded arguments, both copy operands, all LDAP rename targets, receiver boundaries, binary digest arity, wrong contexts and ignored returns. It repeats scans without sources (zero findings) and without sanitizers (same finding sites, no tags). Fixture Go/PHP applications and all sensitive API calls are never executed; invalid-arity examples test matcher boundaries, not compiler or extension interoperability. Reports are isolated in `report/pr94-validation-artifacts`; WSL artifacts are copied back before unmount. Loader, configuration and sanitizer cache state are restored.

矩阵通过真实分析器 CLI 和 SARIF 检查全部 60 条规则，同时覆盖常量/重赋值、非敏感参数、复制双路径、LDAP 全部重命名目标、接收者、二进制摘要参数数、错误上下文及忽略返回值。移除来源时告警必须归零；移除净化器后位置集合保持、标签消失。样例仅用于静态分析，不执行 Go/PHP 应用或敏感 API；错误参数数不是编译/扩展互操作测试。报告隔离于上述目录，WSL 卸载前复制结果，并恢复加载器、配置和净化缓存状态。
