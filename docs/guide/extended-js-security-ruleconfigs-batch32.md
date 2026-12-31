# Extended JS/TS security RuleConfig packs — batch 32

## English

Two optional application adapter packs add 60 rules to `taint_flow_js_input`: software supply chain/CI and data-lakehouse/BI. Each contains 6 `TaintSource` paths, 18 `FuncCallTaintSink` signatures and 6 contextual `FunctionCallSanitizer` contracts. Exactly four files are added; existing registrations and defaults remain as supplied by the baseline.

### Loading and matching

Enable the existing `taint_flow_js_input` and `sanitizer` checkers and explicitly select a pack. Both `.js` and `.ts` use `JavaScriptAnalyzer`. To load both, concatenate their top-level arrays in an application-owned configuration.

```powershell
node --require tsx/cjs src/main.ts --language javascript --analyzer JavaScriptAnalyzer --checkerIds taint_flow_js_input,sanitizer --ruleConfigFile resource/example-rule-config/rule_config_js_supply_chain_ci_extended_ext32a.json --report report/supply-chain32 path/to/project
```

The alternative is `resource/example-rule-config/rule_config_js_datalake_bi_extended_ext32b.json`. Dotted receivers and paths are explicit application-owned contracts, with no inference of arbitrary SDK aliases or vendor-version compatibility. Bind those names to audited adapters or customize a private configuration to match your APIs. Object arguments are tracked as a whole. All sinks accept variable arity (`argNum: -1`); argument indexes are zero-based. All monitor argument 0 except `dependencyChannelPublisher.activatePlan` and `lakeExportDestinationGateway.replacePlan`, which monitor argument 1 after a fixed context argument.

### Context and policy requirements

Each policy takes exactly one input and returns its approved value. Each sanitizer ID is associated with the three sinks in its row only. Applications must implement and audit these policies; this patch supplies static modeling contracts. Incorrect context, ignored returns and wrong arity must not gain matching evidence. These rules model data flow; a finding calls for review and does not establish exploitability. The unchanged baseline retains sanitized findings: a captured, matching return yields two raw SARIF results carrying one and two copies of the evidence tag. Tags do not automatically suppress results or prove that the actual policy is secure. Signing uses established libraries; no cryptographic algorithm is implemented here.

### supply_chain_ci / ext32a: complete inventory and contracts

| Context    | Source                               | Three sinks                                                                                                                            | Policy / sanitizer ID                                                         | Required contract                                                                                                                                          |
| ---------- | ------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| registry   | `packageRegistryRequest.publication` | `packageRegistryPublisher.publishVersion`<br>`packageDistTagGateway.moveTag`<br>`packageAccessPolicyGateway.update`                    | `supplyChainCiPolicy.authorizedRegistryPublication`<br>`ext32a.js.registry`   | Bind registry, package scope, version, distribution tag and access policy to publisher authorization; reject overwrite and unapproved registries.          |
| artifact   | `artifactPublicationRequest.bundle`  | `buildArtifactPublisher.publishBundle`<br>`artifactPromotionGateway.promoteRelease`<br>`artifactRetentionGateway.replacePolicy`        | `supplyChainCiPolicy.approvedArtifactPublication`<br>`ext32a.js.artifact`     | Bind artifact digest, build identity, repository, destination and retention to the approved release; authorize promotion.                                  |
| sbom       | `sbomAttestationRequest.document`    | `sbomAttestationPublisher.publishDocument`<br>`componentEvidenceGateway.attachSbom`<br>`sbomCatalogPublisher.replaceRecord`            | `supplyChainCiPolicy.validatedSbomAttestation`<br>`ext32a.js.sbom`            | Validate SBOM schema, component identifiers, release binding, provenance of evidence and disclosure policy.                                                |
| provenance | `provenanceSigningRequest.statement` | `provenanceSigningGateway.signStatement`<br>`buildIdentitySigner.issueAttestation`<br>`provenanceTransparencyPublisher.submitEntry`    | `supplyChainCiPolicy.authorizedProvenanceStatement`<br>`ext32a.js.provenance` | Authorize signing identity and approved key through established signing libraries; validate statement schema and bind subject digest, builder and release. |
| release    | `releaseHookRequest.action`          | `releaseHookDispatcher.dispatchAction`<br>`releaseAutomationGateway.scheduleHook`<br>`releaseWorkflowPublisher.activateStep`           | `supplyChainCiPolicy.approvedReleaseHook`<br>`ext32a.js.release`              | Authorize project, environment and release identity; allow only approved hook actions, parameters and execution contexts.                                  |
| dependency | `dependencyPromotionRequest.plan`    | `dependencyMirrorPublisher.syncPackage`<br>`lockfilePromotionGateway.publishLock`<br>`dependencyChannelPublisher.activatePlan` (arg 1) | `supplyChainCiPolicy.approvedDependencyPlan`<br>`ext32a.js.dependency`        | Pin dependency identity, approved source and integrity metadata; validate lockfile and authorize mirror and channel changes.                               |

### datalake_bi / ext32b: complete inventory and contracts

| Context    | Source                                       | Three sinks                                                                                                                                      | Policy / sanitizer ID                                                    | Required contract                                                                                                                                               |
| ---------- | -------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| lakehouse  | `lakehouseMutationRequest.operation`         | `lakehouseTransactionGateway.applyMutation`<br>`lakeTableMaintenanceGateway.rewritePartitions`<br>`lakeSnapshotPublisher.activateSnapshot`       | `datalakeBiPolicy.authorizedLakehouseMutation`<br>`ext32b.js.lakehouse`  | Authorize tenant, catalog, table and partition; validate schema, mutation bounds and snapshot consistency.                                                      |
| query      | `biQueryExecutionRequest.statement`          | `biQueryEngineGateway.executeStatement`<br>`semanticQueryDispatcher.submitQuery`<br>`biScheduledQueryGateway.replaceStatement`                   | `datalakeBiPolicy.approvedBiQuery`<br>`ext32b.js.query`                  | Bind query to caller, tenant and catalog; use established parameter binding or validated structured query generation, permitted operations and resource limits. |
| connector  | `etlConnectorChangeRequest.options`          | `etlConnectorRegistry.configureAdapter`<br>`ingestionConnectorGateway.activateOptions`<br>`etlCredentialBindingGateway.replaceConnection`        | `datalakeBiPolicy.approvedEtlConnector`<br>`ext32b.js.connector`         | Allow approved connector types, endpoints and credential references; authorize network access, tenant binding and ingestion limits.                             |
| federation | `catalogFederationRequest.binding`           | `catalogFederationGateway.attachCatalog`<br>`federatedNamespacePublisher.replaceBinding`<br>`crossCatalogAccessGateway.grantMapping`             | `datalakeBiPolicy.authorizedCatalogFederation`<br>`ext32b.js.federation` | Authorize both catalogs and principals, restrict namespaces and credential delegation, and enforce tenant isolation.                                            |
| udf        | `warehouseUdfRegistrationRequest.definition` | `warehouseUdfRegistry.registerDefinition`<br>`warehouseFunctionPublisher.replaceBody`<br>`udfRuntimeBindingGateway.activateDefinition`           | `datalakeBiPolicy.approvedWarehouseUdf`<br>`ext32b.js.udf`               | Authorize function owner and runtime, validate definition and dependency origins, and constrain privileges, external access and resource use.                   |
| export     | `warehouseExportPipelineRequest.plan`        | `warehouseExportPipelineGateway.publishPlan`<br>`biExtractDeliveryGateway.dispatchExtract`<br>`lakeExportDestinationGateway.replacePlan` (arg 1) | `datalakeBiPolicy.approvedWarehouseExport`<br>`ext32b.js.export`         | Authorize dataset and destination; enforce row and column policy, redaction, destination allowlist and export limits.                                           |

### Historical uniqueness and portable fallback

Live mode reads all 554 tracked baseline JSONs and every added, modified or renamed JSON destination in all PR1–PR95 commits from `../../pr-deliverables/GIT_MANIFEST.json`. Git diffs determine the paths, independently of advisory manifest file lists. Required labels, commit revisions and baseline revision are checked. Available siblings `../pr97` and `../pr98` are read-only scanned, including non-ignored untracked JSONs. All current manifest entries are scanned even when the manifest later grows beyond 95 PRs.

The embedded gzip/base64 snapshot records 98 references, 1852 JSON reads and 6248 distinct historical identity projections. The 3 non-strict JSON reads retain their paths and content hashes in per-reference receipts. The 60 new rules have 120 independent projections and zero internal or historical collisions. Independently checked projections are `(kind, fsig)`, `(calleeType, fsig)`, `('source', path)` and sanitizer `id`; changing arguments, scope or attributes cannot conceal the relevant reused identity. Historical rules may already overlap; the freshness guarantee concerns this batch.

Only an absent manifest enables fallback. A present malformed, incomplete or drifted manifest, or unreadable live reference, fails. SHA-256 verifies compressed bytes, decoded JSON and the sorted identity set. Available siblings are rescanned during fallback; snapshot identities remain reserved if a sibling disappears. `YASA_REQUIRE_ALL_REFERENCES=1` requires live history. Optional overrides: `YASA_PR96_MANIFEST`, `YASA_BASELINE_ROOT`, `YASA_PR96_REPOSITORY`.

- Compressed SHA-256: `40e6bf2388bcea1966b752c033fd40a80f11b7e1aaa6a20ab8b784207d09c0ee`
- Decoded JSON SHA-256: `fcd6feacc3a95a45c2d39e04cf282c05859b6d1ba88d9eec065e09372d63a464`

### Verification

Two packs × two languages × configured / sources removed / sanitizers removed = 12 real CLI scans. Each monolingual project has 162 separate files and custom entrypoints: all 108 source/sink pairs, 18 literal controls, 30 sanitizer cases and 6 unmonitored-argument controls. Expected raw results per project: configured 138 (12 tagged), sources removed 0, sanitizers removed 132. All 30 clean controls remain empty. Assertions cover exact signatures, attributes, file/line/column, ordered traces, contextual evidence, completed scan statistics and JS/TS parity. Fixtures are inert source text; adapter calls, publication, signing and warehouse operations never execute.

```powershell
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
$env:YASA_REQUIRE_ALL_REFERENCES="1"
node -e "require('tsx/cjs');const Mocha=require('mocha');const m=new Mocha({timeout:1800000});m.addFile('test/rules-basic-handler/test-extended-js-security-ruleconfigs-batch32.ts');m.run(f=>{process.exitCode=f?1:0});"
npx.cmd prettier --check resource/example-rule-config/rule_config_js_supply_chain_ci_extended_ext32a.json resource/example-rule-config/rule_config_js_datalake_bi_extended_ext32b.json test/rules-basic-handler/test-extended-js-security-ruleconfigs-batch32.ts docs/guide/extended-js-security-ruleconfigs-batch32.md
```

Artifacts are under ignored `logs/pr96-validation-artifacts`. To exercise portable mode without altering the real manifest, unset `YASA_REQUIRE_ALL_REFERENCES` and point `YASA_PR96_MANIFEST` at a nonexistent path. Remove a temporary dependency junction only with `[System.IO.Directory]::Delete('node_modules')`, never recursively.

## 中文

本批仅新增四个文件，提供软件供应链/CI 和数据湖仓/BI 两个可选 JS/TS 规则包，共 60 条。每包均有 6 个输入源、18 个敏感调用和 6 个上下文净化契约，使用现有 `taint_flow_js_input` 和 `sanitizer`。供应链包覆盖包注册表、制品发布、SBOM 证明、来源签名、发布钩子和依赖提升；数据包覆盖湖仓变更、BI 查询、ETL 连接器、目录联邦、仓库 UDF 和导出流水线。

### 加载、参数与策略

按上述命令显式加载规则包，JS/TS 均使用 `JavaScriptAnalyzer`；两个包同时使用时合并顶层数组。所有点分名称是应用自有适配器契约，应按实际接口绑定或定制，不推断任意 SDK 别名。对象按整体跟踪；sink 允许可变参数，参数从零计数。除 `dependencyChannelPublisher.activatePlan` 和 `lakeExportDestinationGateway.replacePlan` 跟踪固定上下文之后的参数 1 外，其余均跟踪参数 0。

上表列出全部输入源、敏感调用、净化 ID 和策略要求。注册表策略绑定包、版本、标签、权限及发布者；制品策略绑定摘要、构建身份、仓库和发布目标；SBOM 策略检查格式、组件、发布关联与信息披露；来源签名策略通过成熟签名库授权身份和密钥并校验声明、主体摘要及构建者；发布钩子策略限制环境、动作和参数；依赖策略固定来源、完整性元数据、锁文件及提升权限。

湖仓策略授权表、分区和快照变更；查询策略绑定租户及目录，使用参数绑定或经过验证的结构化查询生成并限制操作与资源；连接器策略约束端点、类型、凭据引用和网络权限；联邦策略授权两端目录及身份，限制委托和命名空间；UDF 策略限制运行时、依赖来源、权限和资源；导出策略约束数据集、行列权限、脱敏、目标和导出量。

策略由应用实现并审计，每项仅接收一个输入并返回批准值，每个 ID 仅关联同一上下文的三个 sink。错误上下文、忽略返回值和错误参数数量不应得到匹配标签。本基线保留带净化证据的告警：正确捕获返回值产生两条原始 SARIF，分别携带一份和两份标签；标签不能证明策略实现安全，也不自动抑制结果。测试仅分析静态文本，不执行发布、签名、查询或外部调用。

### 去重、回退与复现

实时模式动态读取基线全部 554 个跟踪 JSON 和 PR1–PR95 全部提交的新增、修改、重命名目标 JSON；路径由 Git 推导，并校验基线及提交版本。存在的 PR97、PR98 相邻工作树进行只读扫描，包括非忽略的未跟踪 JSON。快照包含 98 个引用、1852 次 JSON 读取、6248 个独立历史投影，3 次非严格 JSON 读取保留路径和内容哈希。新增 60 条规则的 120 个身份投影与历史及内部均零碰撞；历史规则原有重叠不在本批唯一性保证范围内。

仅清单缺失时允许内嵌 gzip/base64 回退，压缩字节、解压 JSON 和排序投影集均通过 SHA-256 校验。清单损坏、缺少 PR、版本漂移或历史不可读直接失败；回退仍扫描存在的相邻工作树并保留快照身份。`YASA_REQUIRE_ALL_REFERENCES=1` 强制实时历史，覆盖变量和两项校验和见英文说明。可将清单覆盖变量指向不存在的路径验证回退，无需改动真实清单。

上述命令执行两个 TypeScript 检查、程序化 Mocha 和四文件格式检查。两个包 × 两种语言 × 三种模式共 12 次真实 CLI 扫描，每项目 162 个文件及入口，包含 108 个源/调用组合、18 个字面量对照、30 个净化案例及 6 个非监控参数对照。原始结果依次为 138 条（12 条带标签）、0 条、132 条；30 个干净对照均为零。测试验证精确调用、属性、位置、顺序轨迹、标签、扫描统计与语言一致性。工件写入忽略目录，临时依赖 junction 必须使用非递归目录删除 API 清理。
