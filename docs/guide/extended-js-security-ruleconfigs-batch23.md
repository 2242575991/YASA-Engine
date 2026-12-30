# Extended JS/TS security RuleConfig packs — batch 23

## English

Two optional packs add 60 rules for `taint_flow_js_input`: AI/LLM/tool/MCP/vector/sandbox/notebook boundaries (`ext23a`) and container/orchestration/SSH/DNS/proxy/CI runner boundaries (`ext23b`). Each pack contains six `TaintSource` paths, eighteen `FuncCallTaintSink` rules and six contextual `FunctionCallSanitizer` rules. This patch adds four files.

### Load and interpret the packs

Select either file with `--ruleConfigFile`:

- `resource/example-rule-config/rule_config_js_ai_extended_ext23a.json`
- `resource/example-rule-config/rule_config_js_infra_extended_ext23b.json`

Enable the existing `taint_flow_js_input` and `sanitizer` checkers. `JavaScriptAnalyzer` handles both `.js` and `.ts`. To enable both packs, concatenate their top-level arrays in an application-owned configuration.

```powershell
node --require tsx/cjs src/main.ts --analyzer JavaScriptAnalyzer --language javascript --checkerIds taint_flow_js_input,sanitizer --ruleConfigFile resource/example-rule-config/rule_config_js_ai_extended_ext23a.json --report report/ai23 path/to/project
```

These are explicit syntactic receiver/path models. Bind application objects to the receiver names below, or adapt a private copy to the project; arbitrary SDK aliases and types are not discovered automatically. The twelve source paths describe application trust boundaries and must be bound where external/model-generated data enters the application. They are not universal SDK event schemas. Sources have `all` file/function scope. Sink `args` are zero-based; `argNum: -1` allows varying arities. Object arguments are monitored as a whole. A finding asks for review of a sensitive flow; it does not establish exploitability or prove that all uses of an API are unsafe.

The Kubernetes signatures model the current object-parameter form (`{ namespace, body, ... }` at argument 0), not older positional SDK forms. Qdrant query input is argument 1; its collection name is argument 0. SSH SFTP `fastPut` monitors the remote path at argument 1. Reverse proxy `web` and `ws` monitor options at arguments 2 and 3 respectively. Docker `buildImage` monitors its input archive/path at argument 0. Project-specific policies should cover other sensitive arguments and nested fields as needed.

### Contextual policy contracts

`aiExecutionPolicy.*` and `infraExecutionPolicy.*` are application functions to implement and audit. This change provides modeling contracts, not implementations or SDK-provided security guarantees. A policy accepts exactly one argument and returns the validated value. `SANITIZER.FILTER_BY_FUNCTIONCALL` attaches evidence to that return only. Every ID is referenced by exactly three sinks in one context; each consuming API still requires its own schema and policy review.

| Context suffix     | Required application policy                                                                                                                                                                                 |
| ------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `llm-request`      | Enforce model/tool allowlists, approved system instructions, tenant separation, data disclosure limits and operation-specific request schemas. Prompt text alone is not a security boundary.                |
| `tool-input`       | Validate tool identity and argument schema, authorize the caller and operation, and restrict tool capabilities.                                                                                             |
| `mcp-request`      | Allowlist server, method, prompt and resource URI; authorize subscriptions/requests and validate the protocol payload.                                                                                      |
| `vector-query`     | Enforce tenant/collection isolation, authorized filters and bounded query options; validate string versus structured query forms for each API.                                                              |
| `sandbox-command`  | Permit only approved programs/code and capabilities; enforce isolation, filesystem/network limits and runtime quotas. Shell quoting alone does not establish this contract.                                 |
| `notebook-code`    | Approve executable code and language, apply kernel/browser capability limits, and enforce resource and data access policies. Jupyter accepts an execute-request object, while other sinks accept code text. |
| `container-input`  | Validate image identity, build input provenance, mounts, privileges, network settings and exec options according to each Docker operation.                                                                  |
| `workload-options` | Validate namespace, service account, image, volumes, security context and patch scope; authorize workload changes.                                                                                          |
| `ssh-operation`    | Validate host/account and host keys, authorize the command, or confine the remote file path, according to the operation.                                                                                    |
| `dns-target`       | Validate query domains and permitted resolver addresses; enforce destination and egress policy for the selected DNS operation.                                                                              |
| `proxy-options`    | Restrict target/forward origins, protocols and destinations; preserve certificate checks and review headers/options.                                                                                        |
| `runner-input`     | Allowlist executable identity/command syntax or download origin and artifact integrity; isolate runner capabilities and protect credentials.                                                                |

At the unchanged baseline, sanitizer evidence remains in raw SARIF findings. Captured policy returns emit two tagged findings, containing one tag and two copies of the same tag respectively. Wrong context, ignored return and extra arguments remain untagged. Removing sanitizers reduces raw result multiplicity; the tests preserve and assert this engine behavior without deduplicating findings or claiming suppression.

### Complete historical audit and portable fallback

When `../../pr-deliverables/GIT_MANIFEST.json` exists, tests dynamically read all 554 tracked baseline JSONs and every added/modified/renamed JSON destination from all 84 manifest commits, PR1–PR84. Paths come from `git diff-tree -M --diff-filter=AMR`, independently of advisory manifest file lists. Commit blobs are read with `git cat-file --batch`. The baseline revision and all required PR labels/commits are checked; unreadable historical content fails. Every available `../pr86` and `../pr87` checkout is read only, including tracked and nonignored untracked JSONs.

The embedded snapshot captures 87 reference receipts, 1,834 JSON reads and 5,100 distinct historical projections. The new batch has 120 independent projections and zero historical/internal collisions. Deduplication independently reserves `(kind, fsig)`, `(calleeType, fsig)`, `('source', path)` and sanitizer `id`. Changing arguments, attributes, scope, checker IDs or receiver type cannot hide a reused signature. Historical duplicates may already exist; the guarantee is that the new batch adds none.

Each receipt records the reference/commit, JSON count, normalized content SHA-256, parse failures, RuleConfig/rule counts and projection digest. The historical `resource/checker/lib-arg-to-this-sid-blacklist.json` contains non-JSON syntax; its bytes and parse failure are recorded rather than silently treated as rules.

Only an absent manifest enables the embedded gzip/base64 fallback. SHA-256 verifies compressed bytes and decoded JSON, followed by inventory uniqueness and digest checks. A present malformed, incomplete, relabeled or unreadable manifest fails instead of falling back. Snapshot keys remain reserved if an optional sibling disappears or changes; live siblings are also scanned in fallback mode. `YASA_REQUIRE_ALL_REFERENCES=1` forbids fallback. Alternate locations are supported through `YASA_PR85_MANIFEST`, `YASA_BASELINE_ROOT` and `YASA_PR85_REPOSITORY`.

Snapshot checksums:

- gzip SHA-256: `635839cb03d1b66e4c20cd9da3abd0298b01514a428ff9f1df29dc78eac33964`
- decoded JSON SHA-256: `54f0090458b89f90ab4ce1ae70a8b5aa0e406c714cdb7297ae1eb117188a59a5`

### Validation and reproduction

The programmatic Mocha suite validates the exact production inventories, independent collision projections, malformed/partial/relabeled manifest rejection and corrupted gzip rejection. It also loads both packs through production `Rules`, `Checker` and `SanitizerChecker`.

Twelve real CLI scans cover two packs × two languages × three modes: configured, sources removed and sanitizers removed. Each monolingual project contains 162 unique entrypoints: 108 source–sink pairs, eighteen constant-input controls, thirty sanitizer context/return/arity cases and six other-argument controls. Fixtures are inert text parsed by the analyzer; SDK calls are never executed. Each project expects 138 configured raw findings (twelve tagged), zero without sources and 132 without sanitizers. Thirty clean controls stay empty. Assertions check exact sink rules/attributes, ordered source/assignment/sink traces, file/line/column locations, sanitizer IDs and evidence positions, scan completion, file/entrypoint counts and JS/TS parity.

Other-argument controls characterize the configured positions only. They do not establish safety for Qdrant collection names, sandbox working directories/languages, proxy request objects, CI command arguments, callbacks or SDK transport options. Applications must review those boundaries separately. Sanitizer fixtures test modeling behavior, not the security of a real policy implementation.

```powershell
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
node -e "require('tsx/cjs');const Mocha=require('mocha');const m=new Mocha({reporter:'dot',timeout:1800000});m.addFile('test/rules-basic-handler/test-extended-js-security-ruleconfigs-batch23.ts');m.run(f=>{process.exitCode=f?1:0});"
npx.cmd prettier --check resource/example-rule-config/rule_config_js_ai_extended_ext23a.json resource/example-rule-config/rule_config_js_infra_extended_ext23b.json test/rules-basic-handler/test-extended-js-security-ruleconfigs-batch23.ts docs/guide/extended-js-security-ruleconfigs-batch23.md
```

To exercise portable mode without changing the manifest, set `YASA_PR85_MANIFEST` to a nonexistent path and leave `YASA_REQUIRE_ALL_REFERENCES` unset. For mandatory live history, set `YASA_REQUIRE_ALL_REFERENCES=1`. Commands, raw reports and receipts are stored under ignored `logs/pr85-validation-artifacts`. Review before cleanup. Remove a temporary dependency junction only with `[System.IO.Directory]::Delete('node_modules')`, without recursion; temporary `report` and `logs` directories can be removed using Node `fs.rmSync`.

### API references

Receiver names in this pack are project bindings. API shapes were checked against upstream references: [OpenAI Responses](https://github.com/openai/openai-node/blob/main/docs/responses.md), [Anthropic messages](https://github.com/anthropics/anthropic-sdk-typescript), [Google Gen AI](https://github.com/googleapis/js-genai), [LangChain tools](https://docs.langchain.com/oss/javascript/langchain/tools), [MCP TypeScript SDK](https://github.com/modelcontextprotocol/typescript-sdk/blob/v1.x/src/client/index.ts), [Qdrant query](https://api.qdrant.tech/api-reference/search/query-points), [Milvus search](https://milvus.io/api-reference/node/v2.6.x/Vector/search.md), [Weaviate similarity search](https://docs.weaviate.io/weaviate/search/similarity), [E2B](https://docs.e2b.dev/), [Daytona process](https://www.daytona.io/docs/en/typescript-sdk/process/), [isolated-vm](https://github.com/laverdet/isolated-vm), [Jupyter kernel](https://jupyterlab.readthedocs.io/en/4.4.x/api/interfaces/services.Kernel.IKernelConnection-1.html), [Pyodide](https://pyodide.org/en/stable/usage/api/js-api.html), [Dockerode](https://github.com/apocas/dockerode), [Kubernetes JavaScript client](https://kubernetes-client.github.io/javascript/), [ssh2](https://github.com/mscdex/ssh2), [Node DNS](https://nodejs.org/api/dns.html), [node-http-proxy](https://github.com/http-party/node-http-proxy), [Actions exec](https://raw.githubusercontent.com/actions/toolkit/main/packages/exec/README.md) and [Actions tool-cache](https://raw.githubusercontent.com/actions/toolkit/main/packages/tool-cache/README.md). SDK version changes may require adapting the private configuration.

## 中文

本批新增两个可选 JS/TS 安全规则包，共 60 条规则。AI 包覆盖 LLM 请求、工具执行、MCP、向量数据库、沙箱和 notebook；infra 包覆盖容器、编排、SSH、DNS、代理和 CI runner。每包包含 6 个输入源、18 个敏感调用和 6 个上下文 `FunctionCallSanitizer`，只使用已注册的 `taint_flow_js_input`。补丁仅新增四个文件。

### 加载与边界

通过 `--ruleConfigFile` 选择上述 JSON，并启用 `taint_flow_js_input` 和 `sanitizer`；JS、TS 均使用 `JavaScriptAnalyzer`。同时加载时，在应用自己的配置中合并两个顶层数组。规则是显式的变量名/路径匹配，需要把应用对象绑定到清单中的名称，或调整私有配置，不会自动推断任意 SDK 别名。十二个源路径是应用输入边界示例，不是所有 SDK 通用的事件字段。

参数位置从零开始；`argNum: -1` 接受不同调用参数数量，对象参数整体建模。Kubernetes 使用当前对象式参数 0；Qdrant 查询参数为 1；SFTP `fastPut` 远端路径为 1；代理 `web`、`ws` 的选项分别为 2、3；Docker `buildImage` 监控参数 0 的构建归档/路径。告警表示需要审查的数据流，不直接证明存在可利用漏洞。

### 净化契约与局限

`aiExecutionPolicy.*` 和 `infraExecutionPolicy.*` 必须由应用实现并审计；本补丁只提供模型，不提供净化函数实现。每个策略仅接受一个参数并标记返回值；每个 ID 仅关联本上下文的三个 sink。不同 API 的输入格式和权限仍需逐个审核。

AI 策略依次约束模型与工具允许列表、工具参数和操作授权、MCP 服务/方法/资源、向量查询租户与过滤范围、沙箱代码和能力、notebook 代码和运行环境。infra 策略约束镜像与构建来源/容器权限、命名空间和工作负载、SSH 主机/命令/远端路径、DNS 查询域名与解析器、代理目标与 TLS、CI 程序与下载来源/完整性。提示词、转义或编码不能替代权限和能力隔离。同一上下文中的字符串、对象和路径也不能直接互换，必须符合各 API 契约。

当前基线保留带净化证据的原始 SARIF 结果。捕获正确返回值产生两条带证据结果，分别携带一个和两个相同标签；错误上下文、忽略返回值、错误参数数量不产生对应证据。测试按真实数量和位置验证，不将净化证据解释为自动抑制告警。

### 全历史去重与便携回退

实时模式动态读取基线全部 554 个跟踪 JSON，以及清单 PR1–PR84 全部 84 个提交的新增、修改、重命名目标 JSON；使用 Git diff 确定路径，不依赖清单的建议文件列表，通过批量 Git blob 读取内容。基线版本、PR 标签和提交均校验。存在的 PR86/PR87 相邻工作树只读扫描，含非忽略的未跟踪 JSON。

快照共 87 份引用回执、1,834 次 JSON 读取、5,100 个历史投影。新增 60 条规则形成 120 个独立投影，与历史及本批内部均零冲突。分别检查 `(kind, fsig)`、`(calleeType, fsig)`、`('source', path)` 和 sanitizer ID；修改属性、参数、作用域或 checker ID 不能掩盖签名复用。该保证指本批没有引入重复，不声称历史本身完全无重复。历史 blacklist 文件不是严格 JSON，回执保留其内容哈希和解析失败。

仅在清单不存在时允许内嵌 gzip/base64 快照回退；压缩数据、解压 JSON 和投影集合均校验 SHA-256。清单存在但格式错误、不完整、标签/提交不符或读取失败时立即失败。快照中已观察到的相邻规则保持保留，回退时也扫描仍存在的相邻工作树。`YASA_REQUIRE_ALL_REFERENCES=1` 禁止回退；其他路径通过 `YASA_PR85_MANIFEST`、`YASA_BASELINE_ROOT`、`YASA_PR85_REPOSITORY` 指定。

### 验证

程序化 Mocha 检查精确规则清单、碰撞投影、清单和快照错误拒绝、生产加载器及全部 sanitizer ID。两个包 × JS/TS × 完整配置/删除来源/删除净化器，共 12 次真实 CLI 扫描。每个项目 162 个独立入口包含 108 个源到 sink 组合、18 个常量对照、30 个净化正反例和 6 个其他参数对照；完整配置 138 条结果（12 条带证据）、删除来源 0 条、删除净化器 132 条，30 个干净对照均无结果。验证精确规则、属性、路径顺序、行列位置、净化证据、扫描完成和双语言一致性。

所有 SDK 调用只存在于静态分析文本中，不实际执行。其他参数对照仅验证声明的参数边界，不代表集合名称、沙箱工作目录、执行语言、代理请求、CI 命令参数或传输选项天然安全。净化用例验证分析器模型，不证明真实策略实现安全。复现命令见英文部分；产物位于忽略目录 `logs/pr85-validation-artifacts`。设置不存在的 `YASA_PR85_MANIFEST` 可验证便携回退，无须改动真实清单。临时依赖 junction 必须以非递归方式删除。

## Complete inventory / 完整规则清单

### ai: 6 sources + 18 sinks + 6 sanitizers

| Kind / 类型 | Path or signature / 路径或签名              | Arguments and context / 参数与上下文                     |
| ----------- | ------------------------------------------- | -------------------------------------------------------- |
| Source      | `openaiResponseToolCall.arguments`          | all scopes / 全作用域                                    |
| Source      | `anthropicServerToolUse.input`              | all scopes / 全作用域                                    |
| Source      | `mcpPromptRequest.params.arguments`         | all scopes / 全作用域                                    |
| Source      | `mcpResourceReadRequest.params.uri`         | all scopes / 全作用域                                    |
| Source      | `retrievalDocument.pageContent`             | all scopes / 全作用域                                    |
| Source      | `notebookExecutionRequest.code`             | all scopes / 全作用域                                    |
| Sink        | `openai.responses.create`                   | 0; `NodejsAiModelRequest`; `ext23a.js.llm-request`       |
| Sink        | `anthropic.messages.create`                 | 0; `NodejsAiModelRequest`; `ext23a.js.llm-request`       |
| Sink        | `googleGenAI.models.generateContent`        | 0; `NodejsAiModelRequest`; `ext23a.js.llm-request`       |
| Sink        | `toolNode.invoke`                           | 0; `NodejsAiToolInput`; `ext23a.js.tool-input`           |
| Sink        | `dynamicStructuredTool.invoke`              | 0; `NodejsAiToolInput`; `ext23a.js.tool-input`           |
| Sink        | `agentExecutor.invoke`                      | 0; `NodejsAiToolInput`; `ext23a.js.tool-input`           |
| Sink        | `mcpClient.getPrompt`                       | 0; `NodejsAiMcpRequest`; `ext23a.js.mcp-request`         |
| Sink        | `mcpClient.subscribeResource`               | 0; `NodejsAiMcpRequest`; `ext23a.js.mcp-request`         |
| Sink        | `mcpClient.request`                         | 0; `NodejsAiMcpRequest`; `ext23a.js.mcp-request`         |
| Sink        | `qdrantClient.query`                        | 1; `NodejsAiVectorQuery`; `ext23a.js.vector-query`       |
| Sink        | `milvusClient.search`                       | 0; `NodejsAiVectorQuery`; `ext23a.js.vector-query`       |
| Sink        | `weaviateCollection.query.nearText`         | 0; `NodejsAiVectorQuery`; `ext23a.js.vector-query`       |
| Sink        | `e2bSandbox.commands.run`                   | 0; `NodejsAiSandboxCommand`; `ext23a.js.sandbox-command` |
| Sink        | `daytonaSandbox.process.executeCommand`     | 0; `NodejsAiSandboxCommand`; `ext23a.js.sandbox-command` |
| Sink        | `isolatedVmContext.eval`                    | 0; `NodejsAiSandboxCommand`; `ext23a.js.sandbox-command` |
| Sink        | `e2bSandbox.runCode`                        | 0; `NodejsAiNotebookCode`; `ext23a.js.notebook-code`     |
| Sink        | `kernelConnection.requestExecute`           | 0; `NodejsAiNotebookCode`; `ext23a.js.notebook-code`     |
| Sink        | `pyodide.runPythonAsync`                    | 0; `NodejsAiNotebookCode`; `ext23a.js.notebook-code`     |
| Sanitizer   | `aiExecutionPolicy.approvedModelRequest`    | 0 → return; `ext23a.js.llm-request`                      |
| Sanitizer   | `aiExecutionPolicy.approvedToolInput`       | 0 → return; `ext23a.js.tool-input`                       |
| Sanitizer   | `aiExecutionPolicy.approvedMcpRequest`      | 0 → return; `ext23a.js.mcp-request`                      |
| Sanitizer   | `aiExecutionPolicy.tenantScopedVectorQuery` | 0 → return; `ext23a.js.vector-query`                     |
| Sanitizer   | `aiExecutionPolicy.approvedSandboxCommand`  | 0 → return; `ext23a.js.sandbox-command`                  |
| Sanitizer   | `aiExecutionPolicy.approvedNotebookCode`    | 0 → return; `ext23a.js.notebook-code`                    |

### infra: 6 sources + 18 sinks + 6 sanitizers

| Kind / 类型 | Path or signature / 路径或签名                 | Arguments and context / 参数与上下文                          |
| ----------- | ---------------------------------------------- | ------------------------------------------------------------- |
| Source      | `dockerWebhookEvent.payload`                   | all scopes / 全作用域                                         |
| Source      | `kubernetesAdmissionRequest.object`            | all scopes / 全作用域                                         |
| Source      | `sshGatewayRequest.command`                    | all scopes / 全作用域                                         |
| Source      | `dnsUpdateRequest.records`                     | all scopes / 全作用域                                         |
| Source      | `proxyRouteRequest.target`                     | all scopes / 全作用域                                         |
| Source      | `ciRunnerJob.variables`                        | all scopes / 全作用域                                         |
| Sink        | `dockerClient.createContainer`                 | 0; `NodejsInfraContainerInput`; `ext23b.js.container-input`   |
| Sink        | `dockerContainer.exec`                         | 0; `NodejsInfraContainerInput`; `ext23b.js.container-input`   |
| Sink        | `dockerClient.buildImage`                      | 0; `NodejsInfraContainerInput`; `ext23b.js.container-input`   |
| Sink        | `kubeCoreApi.createNamespacedPod`              | 0; `NodejsInfraWorkloadOptions`; `ext23b.js.workload-options` |
| Sink        | `kubeBatchApi.createNamespacedJob`             | 0; `NodejsInfraWorkloadOptions`; `ext23b.js.workload-options` |
| Sink        | `kubeAppsApi.patchNamespacedDeployment`        | 0; `NodejsInfraWorkloadOptions`; `ext23b.js.workload-options` |
| Sink        | `sshClient.exec`                               | 0; `NodejsInfraSshOperation`; `ext23b.js.ssh-operation`       |
| Sink        | `sshClient.connect`                            | 0; `NodejsInfraSshOperation`; `ext23b.js.ssh-operation`       |
| Sink        | `sshSftp.fastPut`                              | 1; `NodejsInfraSshOperation`; `ext23b.js.ssh-operation`       |
| Sink        | `dnsResolver.resolveTxt`                       | 0; `NodejsInfraDnsTarget`; `ext23b.js.dns-target`             |
| Sink        | `dnsResolver.resolveSrv`                       | 0; `NodejsInfraDnsTarget`; `ext23b.js.dns-target`             |
| Sink        | `dnsResolver.setServers`                       | 0; `NodejsInfraDnsTarget`; `ext23b.js.dns-target`             |
| Sink        | `reverseProxy.web`                             | 2; `NodejsInfraProxyOptions`; `ext23b.js.proxy-options`       |
| Sink        | `reverseProxy.ws`                              | 3; `NodejsInfraProxyOptions`; `ext23b.js.proxy-options`       |
| Sink        | `proxyFactory.createProxyServer`               | 0; `NodejsInfraProxyOptions`; `ext23b.js.proxy-options`       |
| Sink        | `actionsExec.exec`                             | 0; `NodejsInfraRunnerInput`; `ext23b.js.runner-input`         |
| Sink        | `actionsExec.getExecOutput`                    | 0; `NodejsInfraRunnerInput`; `ext23b.js.runner-input`         |
| Sink        | `actionsToolCache.downloadTool`                | 0; `NodejsInfraRunnerInput`; `ext23b.js.runner-input`         |
| Sanitizer   | `infraExecutionPolicy.approvedContainerInput`  | 0 → return; `ext23b.js.container-input`                       |
| Sanitizer   | `infraExecutionPolicy.approvedWorkloadOptions` | 0 → return; `ext23b.js.workload-options`                      |
| Sanitizer   | `infraExecutionPolicy.approvedSshOperation`    | 0 → return; `ext23b.js.ssh-operation`                         |
| Sanitizer   | `infraExecutionPolicy.allowedDnsTarget`        | 0 → return; `ext23b.js.dns-target`                            |
| Sanitizer   | `infraExecutionPolicy.allowedProxyOptions`     | 0 → return; `ext23b.js.proxy-options`                         |
| Sanitizer   | `infraExecutionPolicy.approvedRunnerInput`     | 0 → return; `ext23b.js.runner-input`                          |
