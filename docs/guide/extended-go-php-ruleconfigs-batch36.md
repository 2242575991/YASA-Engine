# Extended Go and PHP RuleConfigs — batch 36 / 扩展规则第 36 批

These opt-in packs add 60 rules for service-mesh configuration, Kubernetes operators, artifact registries and telemetry exporters in Go, and checkout, headless CMS, document pipelines and OAuth/SSO in PHP. Each pack has six sources, eighteen sinks and six contextual return-value sanitizers. Only four new files are required.

本批提供 60 条按需启用的规则：Go 覆盖服务网格、Kubernetes Operator、制品仓库和遥测导出器；PHP 覆盖结算、无头 CMS、文档流水线和 OAuth/SSO。每包包含 6 条来源、18 条汇点及 6 条上下文返回值净化规则，仅新增四个文件。

## Loading / 加载

Use `--ruleConfigFile resource/example-rule-config/rule_config_go_extended_ext36.json` with `GoAnalyzer`, or the corresponding PHP pack with `PhpAnalyzer`. Explicitly enable `taint_flow_go_input` or `taint_flow_php_input` together with `sanitizer` in a project-local CLI config. Set `loadExternalRule: true` and `loadDefaultRule: false` to reproduce the isolated tests. No checker registry changes are needed.

通过 CLI 的 `--ruleConfigFile` 加载对应包，在项目本地配置中选择相应分析器、语言污点检查器和 `sanitizer`。复现隔离测试时启用外部规则并关闭默认规则；无须修改检查器注册表。参数下标均从 0 开始。

## Rule inventory / 规则清单

Go sinks and sanitizers require the listed module or receiver. The four registry sources use the explicit `crane` import alias because the baseline return-source matcher does not resolve imported-module types; adapt the alias when needed. This matches syntax and cannot verify the imported package identity. PHP signatures require the documented local receiver variable path; these are deployment-specific examples using real library APIs. Rename them when the application uses different variables. A receiver name does not prove the runtime class.

Go 汇点和净化器限定模块或接收者；四条仓库来源因基线返回值匹配器不解析导入模块类型而限定 crane 导入别名，别名变化时需适配；此匹配不能验证导入包身份。PHP 签名限定本地变量路径，是使用真实库 API 的项目配置示例。项目变量名不同时需适配；变量名匹配不能证明运行时类身份。

### GO

| Kind / 类型 | Signature / 签名                                                                  | Positions or arity / 参数位置或参数数 | Review context / 审查上下文            |
| ----------- | --------------------------------------------------------------------------------- | ------------------------------------- | -------------------------------------- |
| sources     | `crane.Manifest`                                                                  | return / 返回值                       | `remote/request data / 远端或请求数据` |
| sources     | `crane.Config`                                                                    | return / 返回值                       | `remote/request data / 远端或请求数据` |
| sources     | `crane.Catalog`                                                                   | return / 返回值                       | `remote/request data / 远端或请求数据` |
| sources     | `crane.ListTags`                                                                  | return / 返回值                       | `remote/request data / 远端或请求数据` |
| sources     | `*rest.Request.DoRaw`                                                             | return / 返回值                       | `remote/request data / 远端或请求数据` |
| sources     | `*authv3.CheckRequest.GetAttributes`                                              | return / 返回值                       | `remote/request data / 远端或请求数据` |
| sinks       | `github.com/google/go-containerregistry/pkg/crane.Delete`                         | 0                                     | `GoRegistryDelete`                     |
| sinks       | `github.com/google/go-containerregistry/pkg/crane.Copy`                           | 0, 1                                  | `GoRegistryCopy`                       |
| sinks       | `github.com/google/go-containerregistry/pkg/crane.CopyRepository`                 | 0, 1                                  | `GoRegistryCopy`                       |
| sinks       | `github.com/google/go-containerregistry/pkg/crane.Pull`                           | 0                                     | `GoRegistryRead`                       |
| sinks       | `github.com/google/go-containerregistry/pkg/crane.PullLayer`                      | 0                                     | `GoRegistryRead`                       |
| sinks       | `github.com/google/go-containerregistry/pkg/crane.Push`                           | 1                                     | `GoRegistryWrite`                      |
| sinks       | `github.com/google/go-containerregistry/pkg/crane.Upload`                         | 1                                     | `GoRegistryWrite`                      |
| sinks       | `github.com/google/go-containerregistry/pkg/crane.Load`                           | 0                                     | `GoFilesystemRead`                     |
| sinks       | `github.com/google/go-containerregistry/pkg/crane.LoadTag`                        | 0                                     | `GoFilesystemRead`                     |
| sinks       | `github.com/google/go-containerregistry/pkg/crane.MultiSave`                      | 1                                     | `GoFilesystemWrite`                    |
| sinks       | `github.com/google/go-containerregistry/pkg/crane.Tag`                            | 1                                     | `GoRegistryTag`                        |
| sinks       | `k8s.io/client-go/rest.RESTClientFor`                                             | 0                                     | `GoKubernetesClientConfig`             |
| sinks       | `k8s.io/client-go/rest.UnversionedRESTClientFor`                                  | 0                                     | `GoKubernetesClientConfig`             |
| sinks       | `k8s.io/client-go/rest.HTTPClientFor`                                             | 0                                     | `GoKubernetesClientConfig`             |
| sinks       | `github.com/hashicorp/consul/api.NewClient`                                       | 0                                     | `GoServiceMeshClientConfig`            |
| sinks       | `go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp.WithEndpoint`    | 0                                     | `GoTelemetryDestination`               |
| sinks       | `go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp.WithEndpointURL` | 0                                     | `GoTelemetryDestination`               |
| sinks       | `go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp.WithURLPath`     | 0                                     | `GoTelemetryDestination`               |
| sanitizers  | `unicode/utf8.RuneCount`                                                          | arity 1; args 0                       | `ext36.go.runecount-tag-scalar`        |
| sanitizers  | `math/bits.OnesCount`                                                             | arity 1; args 0                       | `ext36.go.onescount-tag-scalar`        |
| sanitizers  | `math/bits.OnesCount8`                                                            | arity 1; args 0                       | `ext36.go.onescount8-tag-scalar`       |
| sanitizers  | `math/bits.Len`                                                                   | arity 1; args 0                       | `ext36.go.len-tag-scalar`              |
| sanitizers  | `math/bits.TrailingZeros`                                                         | arity 1; args 0                       | `ext36.go.trailingzeros-tag-scalar`    |
| sanitizers  | `math/bits.LeadingZeros`                                                          | arity 1; args 0                       | `ext36.go.leadingzeros-tag-scalar`     |

### PHP

| Kind / 类型 | Signature / 签名                | Positions or arity / 参数位置或参数数 | Review context / 审查上下文             |
| ----------- | ------------------------------- | ------------------------------------- | --------------------------------------- |
| sources     | `checkoutRequest.getContent`    | return / 返回值                       | `remote/request data / 远端或请求数据`  |
| sources     | `checkoutRequest.getRequestUri` | return / 返回值                       | `remote/request data / 远端或请求数据`  |
| sources     | `cmsRequest.toArray`            | return / 返回值                       | `remote/request data / 远端或请求数据`  |
| sources     | `documentRequest.getPayload`    | return / 返回值                       | `remote/request data / 远端或请求数据`  |
| sources     | `ssoRequest.getUserInfo`        | return / 返回值                       | `remote/request data / 远端或请求数据`  |
| sources     | `ssoRequest.getQueryString`     | return / 返回值                       | `remote/request data / 远端或请求数据`  |
| sinks       | `checkoutDb.executeQuery`       | 0                                     | `PhpSqlExpression`                      |
| sinks       | `checkoutDb.executeStatement`   | 0                                     | `PhpSqlExpression`                      |
| sinks       | `cmsDb.fetchAllAssociative`     | 0                                     | `PhpSqlExpression`                      |
| sinks       | `cmsDb.fetchAssociative`        | 0                                     | `PhpSqlExpression`                      |
| sinks       | `documentStorage.read`          | 0                                     | `PhpFilesystemRead`                     |
| sinks       | `documentStorage.write`         | 0                                     | `PhpFilesystemWrite`                    |
| sinks       | `documentStorage.delete`        | 0                                     | `PhpFilesystemDelete`                   |
| sinks       | `documentStorage.copy`          | 0, 1                                  | `PhpFilesystemCopy`                     |
| sinks       | `documentStorage.move`          | 0, 1                                  | `PhpFilesystemRename`                   |
| sinks       | `documentPdf.loadHtml`          | 0                                     | `PhpDocumentHtml`                       |
| sinks       | `documentPdf.stream`            | 0                                     | `PhpDownloadFilename`                   |
| sinks       | `cmsTwig.createTemplate`        | 0                                     | `PhpTemplateExpression`                 |
| sinks       | `cmsTwig.setCache`              | 0                                     | `PhpFilesystemWrite`                    |
| sinks       | `checkoutHttp.request`          | 1                                     | `PhpNetworkEndpoint`                    |
| sinks       | `ssoResponse.setTargetUrl`      | 0                                     | `PhpRedirectTarget`                     |
| sinks       | `cmsResponse.setContent`        | 0                                     | `PhpHtmlResponse`                       |
| sinks       | `documentArchive.extractTo`     | 0                                     | `PhpFilesystemWrite`                    |
| sinks       | `documentArchive.addFile`       | 0                                     | `PhpFilesystemRead`                     |
| sanitizers  | `iconv_strlen`                  | arity 1; args 0                       | `ext36.php.iconv_strlen-sql-scalar`     |
| sanitizers  | `mb_strwidth`                   | arity 1; args 0                       | `ext36.php.mb_strwidth-sql-scalar`      |
| sanitizers  | `iconv_strpos`                  | arity 2; args 0                       | `ext36.php.iconv_strpos-sql-scalar`     |
| sanitizers  | `iconv_strrpos`                 | arity 2; args 0                       | `ext36.php.iconv_strrpos-sql-scalar`    |
| sanitizers  | `grapheme_strrpos`              | arity 2; args 0                       | `ext36.php.grapheme_strrpos-sql-scalar` |
| sanitizers  | `mb_ereg_match`                 | arity 2; args 1                       | `ext36.php.mb_ereg_match-sql-scalar`    |

## Trust boundaries / 信任边界

Go sources represent remote registry metadata, raw Kubernetes API responses, and Envoy authorization request attributes. Registry or API-server authentication does not make tenant-controlled metadata trustworthy for a later destination. Error values are not application validation; fixtures focus on the returned data. See the [crane API](https://pkg.go.dev/github.com/google/go-containerregistry/pkg/crane), [client-go REST API](https://pkg.go.dev/k8s.io/client-go/rest), and [Envoy CheckRequest](https://pkg.go.dev/github.com/envoyproxy/go-control-plane/envoy/service/auth/v3#CheckRequest.GetAttributes).

Go 来源表示仓库元数据、Kubernetes 原始响应和 Envoy 鉴权请求属性。认证过的服务仍可能返回租户控制的内容，后续使用必须按目标场景验证；测试不把错误返回值视为输入校验。

Go registry rules inspect remote references, copy destinations and local archive paths. `Tag` checks only tag slot 1; its image reference is outside that rule. `LoadTag` checks the archive path, excluding the tag selector. Kubernetes client constructors conservatively inspect the whole config argument, covering a tainted `Host`; this may also report non-endpoint fields. Consul `NewClient` similarly covers its config, and exporter options cover endpoint/URL/path configuration before network use. These configuration rules are review cues, not evidence that a network request occurred. See [Consul Config](https://pkg.go.dev/github.com/hashicorp/consul/api#Config) and [OTLP HTTP options](https://pkg.go.dev/go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp).

仓库规则检查远端引用、复制目标及本地归档路径。Tag 仅检查标签参数 1；LoadTag 仅检查归档路径。Kubernetes 和 Consul 构造器保守检查整个配置对象，可能覆盖非地址字段；遥测规则检查导出器地址和 URL 路径配置。这些是配置审查点，不证明已经发出网络请求，也不判断目标是否获得授权。

PHP [HttpFoundation](https://symfony.com/doc/current/components/http_foundation.html) sources model checkout body/URI, CMS JSON, document payload and SSO URL user-info/query. `toArray` requires valid JSON; `getPayload` is aggregate taint. User-info is URL input, not an authenticated identity. [Doctrine DBAL](https://www.doctrine-project.org/projects/doctrine-dbal/en/4.3/reference/data-retrieval-and-manipulation.html) rules check SQL text, excluding bound values. Prefer prepared statements. [Flysystem](https://flysystem.thephpleague.com/docs/usage/filesystem-api/) checks storage paths, including both copy/move operands; adapter root containment does not establish per-user authorization.

PHP 来源包括结算正文/URI、CMS JSON、文档载荷及 SSO URL 用户信息/查询；toArray 需要有效 JSON，载荷采用整体污点。URL 用户信息不代表已认证身份。DBAL 仅检查 SQL 文本，排除绑定值，实际开发应使用参数化查询。Flysystem 检查路径和复制/移动双端；适配器的根目录限制不能替代用户授权。

[Twig](https://twig.symfony.com/doc/3.x/api.html) rules inspect template source and cache location. [Dompdf](https://github.com/dompdf/dompdf) rules inspect HTML input and download filename; remote resource loading depends on its options, and filename handling depends on headers/runtime. [Symfony HTTP client](https://symfony.com/doc/current/http_client.html) checks URL slot 1, excluding method/options. Redirect targets require origin policy; response content assumes an HTML response. [ZipArchive](https://www.php.net/manual/en/class.ziparchive.php) checks extraction destination and local input filename; entry names inside an archive are outside this pack.

Twig 检查模板源码及缓存目录。Dompdf 检查 HTML 和下载名；远程资源取决于选项，下载名风险取决于运行时响应头。HTTP 客户端检查 URL 参数 1，排除方法和选项。SSO 重定向需要来源策略，响应正文规则假定 HTML 场景；ZipArchive 检查解压目标和本地输入文件，不覆盖归档内部条目名。

## Contextual sanitizer tags / 上下文净化标签

The Go [UTF-8 count](https://pkg.go.dev/unicode/utf8#RuneCount) and [bit-count/length operations](https://pkg.go.dev/math/bits) return nonnegative integers. Only their decimal return representations receive tag-scalar labels, accepted exclusively by `crane.Tag` slot 1. Decimal digits satisfy the lexical tag grammar. This does not authorize a tag overwrite, validate an image reference, preserve the original value, or make a numeric string safe as a network destination.

Go 的 UTF-8 计数及位计数/位长度函数返回非负整数，仅返回值的十进制表示获得标签，且只在 crane.Tag 参数 1 中接受。数字满足标签的词法要求，但不授予覆盖权限、不验证镜像引用，也不能用于证明网络地址安全。

PHP [iconv_strlen](https://www.php.net/manual/en/function.iconv-strlen.php), [mb_strwidth](https://www.php.net/manual/en/function.mb-strwidth.php), [iconv_strpos](https://www.php.net/manual/en/function.iconv-strpos.php), [iconv_strrpos](https://www.php.net/manual/en/function.iconv-strrpos.php), [grapheme_strrpos](https://www.php.net/manual/en/function.grapheme-strrpos.php), and [mb_ereg_match](https://www.php.net/manual/en/function.mb-ereg-match.php) return integers or booleans. Tags apply only to transformed returns used as isolated SQL scalars in `checkoutDb.executeQuery`. They never validate the original string or sanitize a branch. False can stringify to an empty string and yield invalid SQL. Runtime extension availability and encoding choices remain application concerns. The regex predicate has a constant pattern in fixtures; the pack does not validate dynamic patterns.

PHP 六个函数返回整数或布尔值，仅转换后的返回值在指定 executeQuery 的独立 SQL 标量上下文中获得标签；不净化原字符串或条件分支。false 转为空串仍可能产生无效 SQL。扩展可用性和编码配置由应用负责；正则样例采用固定模式，本包不验证动态模式。

All tagged findings remain visible. Go baseline propagation may attach a return tag to an expression that also contains raw taint; regression tests require that finding to survive. A tag is evidence of a transformed subexpression, not proof of whole-expression safety. Wrong context, ignored return, wrong arity, and receiver mismatches are tested. Invalid-arity fixtures check matcher boundaries and are not runtime API examples. None of the fixture applications or sensitive API calls is executed.

带标签告警仍保留。Go 基线可能将标签传播到同时包含原始污点的表达式；回归要求此类告警继续可见。标签只说明存在转换后的子表达式，不能证明整个参数安全。测试覆盖错误上下文、忽略返回值、参数数不匹配及接收者错误；错误参数数样例只检查匹配器边界，测试不执行样例应用及敏感 API。

## Complete history audit / 完整历史审计

The harness reads all tracked baseline JSON and every added/modified/renamed JSON destination blob in every PR1–PR99 commit. Git derives file lists independently of the manifest. Nested RuleConfigs are traversed, malformed JSON is counted and hashed, and zero-JSON commits retain audit rows. Historical duplicates are tolerated within history; the 60 new rules must be disjoint from history and each other under `(kind, fsig)`, `(calleeType, fsig)`, source-path, and sanitizer-ID projections. Existing sibling PR102 JSON, including nonignored untracked JSON, is additionally scanned read-only in both modes.

测试读取基线全部跟踪 JSON 和 PR1–PR99 每个提交新增/修改/重命名后的 JSON 目标 blob；文件列表由 Git 独立推导。递归检查嵌套规则，对畸形 JSON 计数和计算摘要，无 JSON 变更提交也保留审计行。历史内部重复允许存在，新增 60 条规则必须在四种投影上与历史及彼此不相交；两种模式均额外只读扫描 PR102 的 JSON，包括未忽略的新文件。

| Evidence / 证据                             | Value / 数值 |
| ------------------------------------------- | ------------ |
| Baseline + manifest rows / 基线及清单审计行 | 100          |
| JSON versions / JSON 版本                   | 746          |
| RuleConfig-bearing versions / 含规则版本    | 145          |
| Historical projections / 历史投影           | 6,380        |
| New rules / 新规则                          | 60           |
| New projections / 新投影                    | 132          |
| New collisions / 新冲突                     | 0            |

The missing-manifest fallback is an embedded gzip snapshot with SHA-256 `4825ae55666f341a7312cdf174f735a6f462bfaeaf341639064768b3318ee866` over decompressed bytes. It stores all 100 rows, manifest digest, per-row content/projection digests and the union. A present incomplete, unreadable or inconsistent manifest fails. `YASA_REQUIRE_ALL_REFERENCES=1` requires live history. Overrides: `YASA_PR103_MANIFEST`, `YASA_PR103_REPOSITORY`, `YASA_BASELINE_ROOT`, `YASA_PR103_PR102_ROOT`; all defaults are checkout-relative.

清单缺失时使用内嵌 gzip 快照，解压内容按上述 SHA-256 验证，保存完整审计行、清单摘要、每行内容/投影摘要及整体投影。清单存在但不完整、不可读或不一致时失败；环境变量可强制实时历史模式，路径默认相对工作树解析。

## Reproduction / 复现

With dependencies installed, run from the checkout root / 安装依赖后在工作树根目录执行：

```powershell
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
npx.cmd prettier --check resource/example-rule-config/rule_config_go_extended_ext36.json resource/example-rule-config/rule_config_php_extended_ext36.json test/rules-basic-handler/test-extended-go-php-ruleconfigs-batch36.ts docs/guide/extended-go-php-ruleconfigs-batch36.md
$env:YASA_REQUIRE_ALL_REFERENCES = '1'
$env:YASA_PR103_LINUX_RUNTIME_TAR = 'path/to/trusted-linux-runtime.tar.gz'
node --require tsx/cjs -e "const Mocha=require('mocha');const m=new Mocha({reporter:'dot',timeout:780000});m.addFile('test/rules-basic-handler/test-extended-go-php-ruleconfigs-batch36.ts');m.loadFiles();m.run(n=>process.exitCode=n?1:0)"
```

Windows runs `PhpAnalyzer` natively. An explicitly configured Linux runtime archive enables the WSL Go/PHP matrix; without it the WSL case is marked pending. The archive must contain Linux `node_modules` and `tools/{node,esbuild,uast4go}`. A supplied but invalid archive fails. WSL unpacks it into private tmpfs, runs `chmod +x` on tools, exports `NODE_PATH`, `ESBUILD_BINARY_PATH` and `YASA_UAST4GO`, copies results back, and unmounts through `trap cleanup EXIT` on success or failure. Native Linux uses local dependencies and `YASA_UAST4GO`. Mount permission is required for the archive workflow.

Windows 原生运行 PHP；显式提供可信 Linux 运行时归档后，在 WSL 执行 Go/PHP 矩阵，否则 WSL 用例标记 pending。归档需包含 Linux 依赖和三个工具；提供无效归档会失败。WSL 在私有 tmpfs 解包、设置执行权限和环境变量，复制结果后通过 EXIT trap 卸载；原生 Linux 使用本地依赖与解析器。归档流程需要挂载权限。

Each analyzer runs production, source-removal and sanitizer-removal scans. Assertions check entrypoint counts, SARIF 2.1.0, exact source/sink snippets and locations, every rule, excluded arguments, dual-path operands, constant/reassignment controls and sanitizer context/arity. Removing sources must produce zero findings; removing sanitizers must preserve finding sites and remove every tag. Loader and sanitizer state is restored after the suite. Temporary outputs are isolated under `report/pr103-validation-artifacts`; remove them and generated logs after verification. Remove a temporary Windows `node_modules` junction with `[System.IO.Directory]::Delete('node_modules')`, never recursive deletion.

每种分析器执行完整规则、移除来源、移除净化器三组扫描，验证入口数量、SARIF、准确片段及行号、每条规则和正反例。移除来源后告警归零；移除净化器后告警位置保持且无标签。结束时恢复加载器及净化器状态，输出隔离在 report 子目录，验证后清理报告和日志；临时依赖 junction 仅删除链接本身。
