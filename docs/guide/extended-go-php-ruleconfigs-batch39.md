# Extended Go and PHP RuleConfig packs: batch 39 / Go 与 PHP 扩展规则包第 39 批

These opt-in packs add 60 rules: each language has six return-value sources, eighteen argument sinks, and six contextual return tags. Load one pack with `--ruleConfigFile resource/example-rule-config/rule_config_go_extended_ext39.json` or the corresponding PHP file, enable its `taint_flow_*_input` checker and `sanitizer`, and set `loadDefaultRule: false` when reproducing the isolated tests. No checker registry or default configuration changes are required.

这两个按需加载的规则包共含 60 条规则，每种语言均为 6 个返回值来源、18 个参数汇点、6 个上下文返回值标签。通过 `--ruleConfigFile` 加载相应文件，启用语言污点检查器和 sanitizer；复现隔离测试时关闭默认规则。无需修改检查器注册表或默认配置。

## Integration contracts / 接入约定

The Go pack models application-owned adapters for cloud DNS controllers, eBPF policy agents, container CNI plugins, and distributed KV/Raft services. The `*ext39.*` receiver names are explicit integration contracts, not names of shipped vendor SDK types. The fixtures import the placeholder module `example.invalid/ext39/contracts`; an application must map these receiver types and method names to its own wrappers before deployment. Sources return untrusted event envelopes as strings. Sinks take the security-sensitive serialized request, path, identifier, endpoint or command in the listed argument slots. They are review boundaries rather than proof that a sensitive operation occurred.

Go 包建模云 DNS 控制器、eBPF 策略代理、容器 CNI 插件以及分布式 KV/Raft 服务的应用自有适配器。`*ext39.*` 是明确的接入接口约定，并非已发布 SDK 的类型。样例导入占位模块，接入应用须将接收者类型和方法映射到实际封装。来源返回不可信事件字符串；汇点检查表中参数位置的序列化请求、路径、标识符、地址或命令，仅提供审查线索，不证明操作已经执行。

The PHP pack uses dedicated receiver aliases for marketplace, ERP invoicing, customer support and media transcoding. Request methods correspond to HttpFoundation; DB calls to DBAL; storage calls to Flysystem; templates to Twig; PDF input to Dompdf; HTTP calls to Symfony HttpClient; archive paths to ZipArchive; response content to an HTML response. `transcodeRunner.runCommand` and the policy receivers are application-owned contracts. Dotted signatures match the configured receiver aliases; they do not discover all objects of those framework classes. Adapt aliases to the application, and retain a regression fixture for each mapping. Constructor arguments in fixtures only establish analysis types and are not runnable setup examples.

PHP 包采用多商户商城、ERP 发票、客服工单和媒体转码场景的专用变量别名。请求、数据库、存储、模板、PDF、HTTP、归档和响应分别对应 HttpFoundation、DBAL、Flysystem、Twig、Dompdf、Symfony HttpClient、ZipArchive 与 HTML 响应；转码执行器和策略接收者由应用实现。点分签名匹配指定变量别名，不覆盖框架同类对象的所有实例。接入时按应用修改别名并保留回归样例；样例构造语句仅用于静态类型分析，不能作为可执行初始化代码。

## Rule inventory / 规则明细

Argument indexes are zero-based. Sources taint returned values; a tag applies to a transformed return, never the original argument.

参数索引从零开始；来源标记返回值，净化标签只作用于转换后返回值，不作用于原始参数。

### GO

| Kind / 类型 | Signature / 签名                                     | Position / 位置 | Context / 上下文                   |
| ----------- | ---------------------------------------------------- | --------------- | ---------------------------------- |
| sources     | `*ext39.DNSFeed.ReadZoneChangeEnvelope`              | return / 返回值 | `untrusted event / 不可信事件`     |
| sources     | `*ext39.DNSFeed.ReadDNSDelegationEvent`              | return / 返回值 | `untrusted event / 不可信事件`     |
| sources     | `*ext39.BPFPolicyFeed.ReadAgentPolicyEnvelope`       | return / 返回值 | `untrusted event / 不可信事件`     |
| sources     | `*ext39.CNIInvocationFeed.ReadCNIInvocationEnvelope` | return / 返回值 | `untrusted event / 不可信事件`     |
| sources     | `*ext39.RaftPeerFeed.ReadRaftPeerEnvelope`           | return / 返回值 | `untrusted event / 不可信事件`     |
| sources     | `*ext39.RaftPeerFeed.ReadRaftKVEnvelope`             | return / 返回值 | `untrusted event / 不可信事件`     |
| sinks       | `*ext39.DNSController.ApplyCloudDNSChanges`          | 0               | `GoDNSRecordMutation`              |
| sinks       | `*ext39.DNSController.DeleteCloudDNSZone`            | 0               | `GoDNSZoneDeletion`                |
| sinks       | `*ext39.DNSController.PublishDNSDelegation`          | 0, 1            | `GoDNSDelegation`                  |
| sinks       | `*ext39.DNSController.SetDNSForwardTarget`           | 0               | `GoDNSForwardEndpoint`             |
| sinks       | `*ext39.DNSController.LoadDNSCredentialFile`         | 0               | `GoDNSCredentialPath`              |
| sinks       | `*ext39.BPFPolicyAgent.LoadAgentBPFObject`           | 0               | `GoBPFObjectPath`                  |
| sinks       | `*ext39.BPFPolicyAgent.AttachAgentBPFProgram`        | 0               | `GoBPFProgramAttachment`           |
| sinks       | `*ext39.BPFPolicyAgent.ReplaceAgentPolicyMap`        | 0               | `GoBPFPolicyMutation`              |
| sinks       | `*ext39.BPFPolicyAgent.PinAgentBPFMap`               | 0               | `GoBPFMapPinPath`                  |
| sinks       | `*ext39.BPFPolicyAgent.SetAgentPolicyBundle`         | 0               | `GoBPFPolicyBundle`                |
| sinks       | `*ext39.CNIPlugin.InvokeCNIPluginBinary`             | 0, 1            | `GoCNIPluginInvocation`            |
| sinks       | `*ext39.CNIPlugin.WriteCNINetworkConfig`             | 0, 1            | `GoCNINetworkConfig`               |
| sinks       | `*ext39.CNIPlugin.JoinCNINetworkNamespace`           | 0               | `GoCNINamespacePath`               |
| sinks       | `*ext39.CNIPlugin.SetCNIRouteTarget`                 | 0               | `GoCNIRouteTarget`                 |
| sinks       | `*ext39.RaftKV.ProposeRaftKVCommand`                 | 0               | `GoRaftKVMutation`                 |
| sinks       | `*ext39.RaftKV.RestoreRaftSnapshotFile`              | 0               | `GoRaftSnapshotPath`               |
| sinks       | `*ext39.RaftKV.AddRaftPeerEndpoint`                  | 0               | `GoRaftPeerEndpoint`               |
| sinks       | `*ext39.RaftKV.DeleteRaftKVPrefix`                   | 0               | `GoRaftKVDeletion`                 |
| sanitizers  | `*ext39.ControlPolicy.AuthorizeDNSChangeEnvelope`    | arity 1; arg 0  | `ext39.go.authorized-dns-change`   |
| sanitizers  | `*ext39.ControlPolicy.ConfineDNSCredentialPath`      | arity 1; arg 0  | `ext39.go.confined-dns-credential` |
| sanitizers  | `*ext39.ControlPolicy.AuthorizeBPFPolicyBundle`      | arity 1; arg 0  | `ext39.go.authorized-bpf-policy`   |
| sanitizers  | `*ext39.ControlPolicy.ConfineCNIPluginInvocation`    | arity 1; arg 0  | `ext39.go.confined-cni-invocation` |
| sanitizers  | `*ext39.ControlPolicy.AuthorizeCNINetworkConfig`     | arity 1; arg 0  | `ext39.go.authorized-cni-config`   |
| sanitizers  | `*ext39.ControlPolicy.AuthorizeRaftKVCommand`        | arity 1; arg 0  | `ext39.go.authorized-raft-command` |

### PHP

| Kind / 类型 | Signature / 签名                             | Position / 位置 | Context / 上下文                        |
| ----------- | -------------------------------------------- | --------------- | --------------------------------------- |
| sources     | `marketplaceRequest.getContent`              | return / 返回值 | `untrusted event / 不可信事件`          |
| sources     | `marketplaceRequest.getQueryString`          | return / 返回值 | `untrusted event / 不可信事件`          |
| sources     | `invoiceRequest.getContent`                  | return / 返回值 | `untrusted event / 不可信事件`          |
| sources     | `supportRequest.getContent`                  | return / 返回值 | `untrusted event / 不可信事件`          |
| sources     | `supportRequest.getQueryString`              | return / 返回值 | `untrusted event / 不可信事件`          |
| sources     | `transcodeRequest.getContent`                | return / 返回值 | `untrusted event / 不可信事件`          |
| sinks       | `marketplaceDb.executeQuery`                 | 0               | `PhpMarketplaceSql`                     |
| sinks       | `marketplaceDb.executeStatement`             | 0               | `PhpMarketplaceSql`                     |
| sinks       | `marketplacePayoutHttp.request`              | 1               | `PhpMarketplacePayoutEndpoint`          |
| sinks       | `marketplaceViews.createTemplate`            | 0               | `PhpMarketplaceTemplate`                |
| sinks       | `invoiceDb.fetchAllAssociative`              | 0               | `PhpInvoiceSql`                         |
| sinks       | `invoicePdf.loadHtml`                        | 0               | `PhpInvoiceHtml`                        |
| sinks       | `invoiceStorage.write`                       | 0               | `PhpInvoiceStoragePath`                 |
| sinks       | `invoiceArchive.addFile`                     | 0               | `PhpInvoiceArchiveInput`                |
| sinks       | `supportDb.fetchAssociative`                 | 0               | `PhpSupportSql`                         |
| sinks       | `supportViews.createTemplate`                | 0               | `PhpSupportTemplate`                    |
| sinks       | `supportAttachmentStorage.read`              | 0               | `PhpSupportAttachmentPath`              |
| sinks       | `supportAttachmentStorage.copy`              | 0, 1            | `PhpSupportAttachmentCopy`              |
| sinks       | `supportResponse.setContent`                 | 0               | `PhpSupportHtmlResponse`                |
| sinks       | `transcodeRunner.runCommand`                 | 0               | `PhpTranscodeCommand`                   |
| sinks       | `transcodeHttp.request`                      | 1               | `PhpTranscodeMediaEndpoint`             |
| sinks       | `transcodeStorage.delete`                    | 0               | `PhpTranscodeDeletionPath`              |
| sinks       | `transcodeArchive.extractTo`                 | 0               | `PhpTranscodeExtractionPath`            |
| sinks       | `transcodeStorage.move`                      | 0, 1            | `PhpTranscodeMove`                      |
| sanitizers  | `marketplacePolicy.authorizedMarketplaceSql` | arity 1; arg 0  | `ext39.php.authorized-marketplace-sql`  |
| sanitizers  | `marketplacePolicy.allowedPayoutEndpoint`    | arity 1; arg 0  | `ext39.php.allowed-payout-endpoint`     |
| sanitizers  | `invoicePolicy.approvedInvoiceHtml`          | arity 1; arg 0  | `ext39.php.approved-invoice-html`       |
| sanitizers  | `supportPolicy.confinedAttachmentPath`       | arity 1; arg 0  | `ext39.php.confined-support-attachment` |
| sanitizers  | `transcodePolicy.approvedTranscodeCommand`   | arity 1; arg 0  | `ext39.php.approved-transcode-command`  |
| sanitizers  | `transcodePolicy.allowedMediaEndpoint`       | arity 1; arg 0  | `ext39.php.allowed-media-endpoint`      |

## Trust boundaries and tag limits / 信任边界与标签限制

DNS event authentication does not authorize zone deletion, record mutation or delegation changes for a tenant. Forwarding targets require an endpoint policy; credential paths require canonical containment and access checks. eBPF object paths, attachment selectors, map replacements, pin paths and policy bundles cross privileged agent boundaries. CNI plugin paths and arguments both require review; network configuration checks cover both destination path and contents. Namespace paths and route targets need explicit policy. Raft replication does not authorize a KV mutation: commands, snapshot paths, peer endpoints and deletion prefixes retain taint until independently validated.

DNS 事件认证不能替代租户对删除区域、修改记录和委派的授权；转发目标须经过地址策略，凭据路径须检查规范化后的目录约束和权限。eBPF 对象、挂载选择、映射替换、固定路径和策略包均跨越特权代理边界。CNI 同时审查插件路径和参数、网络配置路径和内容，并检查命名空间及路由目标。Raft 复制不等于 KV 操作授权，命令、快照、节点地址和删除前缀仍需独立验证。

PHP SQL sinks inspect SQL text, excluding bound values; parameterized queries remain preferable. Storage writes inspect the path and exclude ordinary contents, while copy/move inspect both paths. HTTP sinks inspect URL slot 1, excluding method/options. PDF HTML, template source, HTML response and command strings require their own policies. Archive rules cover extraction destination or local input filename; they do not inspect archive member names. Storage-root containment alone does not establish per-customer authorization.

PHP 的 SQL 汇点检查 SQL 文本，排除绑定值，应用应优先采用参数化查询。存储写入检查路径、不检查普通内容；复制与移动检查两端。HTTP 检查 URL 参数 1，不检查方法和选项。PDF、模板、HTML 响应与命令需要各自策略。归档规则覆盖解压目标或本地输入路径，不检查归档内部条目；存储根目录约束也不能替代用户权限。

The twelve policy methods are contract models, not provided validators. They must return an approved replacement string, or stop processing on failure; a boolean predicate, a permissive identity function, or an unchecked error return does not satisfy the contract. Go contracts respectively require tenant-scoped DNS change authorization, confined credential paths, authorized BPF bundles, an allowlisted CNI invocation, an authorized network configuration, and a tenant-scoped Raft command. PHP contracts respectively require an approved SQL statement, an authorized payout endpoint, invoice-safe HTML, a confined and authorized support attachment path, an allowlisted transcode command, and an authorized media endpoint. Endpoint policies must cover redirects and resolution at use time; command policies must constrain executable and arguments; path policies must handle symlinks and use-time containment. These guarantees must be implemented and independently tested by the integrating application.

十二个策略方法是契约模型，不提供验证实现：必须返回已批准的替代字符串，失败时终止处理；布尔判断、直接原样返回、未检查的错误均不满足契约。Go 六项契约分别要求租户级 DNS 变更授权、凭据路径约束、BPF 策略授权、CNI 调用白名单、网络配置授权和租户级 Raft 命令授权。PHP 六项分别要求 SQL 语句批准、支付目标授权、发票安全 HTML、客服附件路径约束和权限、转码命令白名单及媒体地址授权。地址策略须涵盖使用时解析和重定向；命令策略须约束程序及参数；路径策略须考虑符号链接和使用时目录约束，均由接入应用独立实现并测试。

Each ID is accepted only by the single sink named in the inventory; for multi-argument CNI sinks, its contract applies separately to the transformed operand and does not approve another raw operand. Tags annotate findings rather than remove them. Tests retain findings for mixed raw-plus-tagged input, ignored returns, wrong context, wrong arity and wrong receivers. They check both operands of multi-argument sinks and excluded argument positions. Static scans parse fixtures but never execute their application methods or sensitive operations. The placeholder adapters are syntax-level integration fixtures; they do not validate a vendor SDK or a policy implementation.

每个 ID 仅由明细所列的单个汇点接受；多参数 CNI 汇点逐个标记转换后的操作数，不能因此批准其他原始参数。标签保留告警，不删除告警。测试覆盖原始与带标签数据混合、忽略返回值、错误上下文、错误参数数、错误接收者、多参数汇点两端及排除参数。测试仅静态解析样例，不执行应用方法或敏感操作；占位适配器样例不证明 SDK 或策略实现正确。

## Historical uniqueness / 历史去重

The test reads every tracked JSON in the baseline and every added, modified or renamed destination JSON blob across PR1–PR108, deriving changed paths with Git rather than trusting manifest file lists. Nested configurations are traversed; malformed JSON is counted and hashed; commits without JSON keep audit rows. Existing historical overlaps are tolerated, while the new packs must be disjoint from the historical union and from each other under `(kind, fsig)`, `(calleeType, fsig)`, `('source', path)` and sanitizer-ID projections. PR113 is scanned read-only when present, including nonignored untracked JSON, in both live and fallback modes.

测试读取基线所有跟踪 JSON，以及 PR1–PR108 新增、修改、重命名后的每个 JSON blob；变更路径由 Git 推导，不信任清单文件列表。嵌套配置递归解析，畸形 JSON 计数并计算摘要，无 JSON 的提交保留审计行。允许历史内部已有交集，新增包必须在四种投影上与历史和彼此完全不相交；两种模式均额外只读扫描存在的 PR113，包括未忽略的新 JSON。

| Evidence / 证据                             | Value / 数值 |
| ------------------------------------------- | ------------ |
| Baseline + commit audit rows / 基线及提交行 | 109          |
| JSON versions / JSON 版本                   | 754          |
| RuleConfig-bearing versions / 含规则版本    | 153          |
| Historical projections / 历史投影           | 6,884        |
| New rules / 新规则                          | 60           |
| New projections / 新投影                    | 132          |
| New collisions / 新冲突                     | 0            |

The embedded gzip fallback has SHA-256 `4163ec72642d5a1b2133a862808ce6cedd081d43db311965b2660ffaad7dc4c4` over decompressed bytes and contains all 109 audit rows, the manifest digest, per-row content and projection digests, and the complete projection union. A missing manifest uses the verified snapshot; a present incomplete or inconsistent manifest fails. `YASA_REQUIRE_ALL_REFERENCES=1` requires live history. Checkout-relative defaults can be overridden with `YASA_PR112_MANIFEST`, `YASA_PR112_REPOSITORY`, `YASA_BASELINE_ROOT` and `YASA_PR112_PR113_ROOT`.

清单缺失时采用经 SHA-256 验证的完整快照；清单存在但不完整或不一致时失败，不回退。快照保存全部审计行、清单摘要、逐行内容与投影摘要及完整投影集合。环境变量可要求实时历史或指定路径，默认路径均相对工作树解析。

## Reproduction / 复现

Validation on the requested base passed both TypeScript checks, formatting, 268 Windows Mocha tests and 342 WSL Mocha tests with no pending cases. The observed CLI matrix was:

在指定基线上，两个 TypeScript 检查、格式检查、Windows 268 项和 WSL 342 项 Mocha 测试全部通过，无 pending。实际 CLI 扫描结果如下：

| Runtime / 运行环境 | Fixtures / 样例 | Clean controls / 无告警负例 | Entrypoints / 入口 | Full rules / 完整规则 | Without sources / 移除来源 | Without sanitizers / 移除净化器 |
| ------------------ | --------------- | --------------------------- | ------------------ | --------------------- | -------------------------- | ------------------------------- |
| Windows PHP        | 79              | 27                          | 79                 | 52                    | 0                          | 52                              |
| WSL PHP            | 79              | 27                          | 79                 | 52                    | 0                          | 52                              |
| WSL Go             | 74              | 21                          | 2                  | 118                   | 0                          | 106                             |

The baseline registers Go main twice; tagged Go expressions can repeat traces, while the 53 distinct positive sink sites remain identical after sanitizer removal. The tests assert every site's exact location, tags and controls. Independent inspection found no remaining PR112 tmpfs mount or directory.

基线重复注册 Go main，带标签表达式还可能重复输出轨迹；移除净化器前后的 53 个不同正例汇点位置完全一致。测试逐一断言位置、标签和负例；独立检查确认无 PR112 tmpfs 挂载或目录残留。

Install dependencies, then run from the checkout root / 安装依赖后在工作树根目录执行：

```powershell
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
npx.cmd prettier --check resource/example-rule-config/rule_config_go_extended_ext39.json resource/example-rule-config/rule_config_php_extended_ext39.json test/rules-basic-handler/test-extended-go-php-ruleconfigs-batch39.ts docs/guide/extended-go-php-ruleconfigs-batch39.md
$env:YASA_REQUIRE_ALL_REFERENCES = '1'
$env:YASA_PR112_LINUX_RUNTIME_TAR = 'path/to/trusted-linux-runtime.tar.gz'
node --require tsx/cjs -e "const Mocha=require('mocha');const m=new Mocha({reporter:'dot',timeout:780000});m.addFile('test/rules-basic-handler/test-extended-go-php-ruleconfigs-batch39.ts');m.loadFiles();m.run(n=>process.exitCode=n?1:0)"
```

Windows runs `PhpAnalyzer` natively. With the configured trusted Linux runtime archive, Windows also runs the Go and PHP matrices in WSL using real `uast4go` and Linux Node. The archive must contain Linux `node_modules` and `tools/{node,esbuild,uast4go}`; no fixture application or network request is executed. WSL mounts a private tmpfs, extracts there, sets tool permissions plus `NODE_PATH`, `ESBUILD_BINARY_PATH` and `YASA_UAST4GO`, and always unmounts using `trap cleanup EXIT`. A configured invalid archive fails; without the archive the Windows WSL case reports pending. Native Linux uses local dependencies and `YASA_UAST4GO` or the SDK under `deps`.

Windows 原生运行 PhpAnalyzer；配置可信 Linux 运行时归档后，还通过 WSL 中的真实 uast4go 和 Linux Node 运行 Go/PHP 矩阵。归档须含 Linux 依赖及三个工具。WSL 使用私有 tmpfs，设置工具权限和环境变量，通过 EXIT trap 无论成功失败均卸载。指定无效归档会失败，未指定时 Windows 的 WSL 用例显示 pending；原生 Linux 使用本地依赖及指定解析器或 deps SDK。全程不执行样例应用或网络请求。

Each analyzer performs full-rule, source-removal and sanitizer-removal CLI scans. Assertions cover entrypoint counts, SARIF 2.1.0, exact sink sites and attributes, source-to-sink snippets, every rule, clean constants and reassignment controls. Source removal must yield zero findings; sanitizer removal must keep the same finding sites and remove all tags. Loader and sanitizer state is restored after the suite. Temporary results are isolated under `report/pr112-validation-artifacts`; remove generated report/log directories after validation. A temporary Windows dependency junction must be removed nonrecursively with `[System.IO.Directory]::Delete('node_modules')`.

每种分析器分别执行完整规则、移除来源、移除净化器三组 CLI 扫描；断言入口数量、SARIF、汇点位置与属性、完整片段、每条规则、常量及覆盖赋值负例。移除来源后告警归零；移除净化器后位置保持且标签消失。测试后恢复加载器状态，验证后清理报告及日志；临时依赖 junction 仅以非递归方式删除链接本身。
