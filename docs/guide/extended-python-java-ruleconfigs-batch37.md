# Extended Python and Java security RuleConfigs — batch 37 / 第 37 批扩展安全规则

These opt-in example packs define application adapter contracts, with 30 rules per
language: 6 return-value sources, 18 argument sinks and 6 contextual return
sanitizers. Python covers vector-database connectors, LLM evaluation sandboxes,
clinical FHIR ingestion and distributed schedulers. Java covers core banking
ISO20022, reactive API gateways, multi-tenant IAM and supply-chain SBOM processing.

本批是应用适配器契约示例，每种语言包含 6 条源、18 条汇、6 条净化规则，共 60 条。
它们需要应用显式采用对应封装接口，不是现有第三方 SDK 的内置 API。
本补丁不提供适配器实现，也不声称已经覆盖真实第三方项目。

Python uses the application-owned namespace `security_adapters`; Java uses
`org.example.securityadapters`. Implement these contracts in trusted integration
code or map signatures to audited wrappers. Sources take no arguments and return
untrusted request/job text. Every sink takes `(trusted_context, payload)` and
selects only argument 1. Context must come from authenticated server state.
Sanitizers take exactly one string, return an approved string or raise, and obtain
policy from immutable authenticated context. A boolean predicate, logging,
normalization alone or unchecked pass-through does not satisfy these contracts.

污点源无参数，返回请求或任务中的不可信文本。汇的参数 0 是可信上下文，
参数 1 是受检数据。净化器从不可变的认证上下文获取策略，失败必须抛出异常，
成功仅返回已批准的字符串。布尔判断、记录日志、单纯规范化和无检查透传不满足契约。

Audit each sanitizer implementation before enabling it. The baseline retains
findings with matching sanitizer tags; a tag is evidence, not proof of security
or automatic suppression. Ignoring the return leaves the original input tainted.
Each sanitizer is referenced by exactly one sink; approval is context-specific.

启用净化器前必须审计实现。引擎保留带净化标签的报告，标签不是安全证明，
不会自动消除报告。忽略返回值不能净化原始输入；每条净化规则仅适用于其指定汇。

## Complete inventory / 完整清单

Java shows `calleeType / fsig`; Python shows the exact full dotted name.
Sinks select `args: ["1"]`; sanitizers select `args: ["0"]` with `argNum: 1`.
Java 同时匹配类型与方法名，Python 精确匹配完整限定名。

### Python

| Kind / 类型 | Signature / 签名                                                     | Contract / 契约                                                                                                                                                                                                                                                                  |
| ----------- | -------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| sources     | `security_adapters.vector_ingress.read_collection_selector`          | Untrusted vector collection selector / 不可信向量集合选择器                                                                                                                                                                                                                      |
| sources     | `security_adapters.vector_ingress.read_filter_expression`            | Untrusted vector filter / 不可信向量过滤表达式                                                                                                                                                                                                                                   |
| sources     | `security_adapters.eval_ingress.read_eval_snippet`                   | Untrusted evaluation snippet / 不可信评测代码                                                                                                                                                                                                                                    |
| sources     | `security_adapters.fhir_ingress.read_bundle_payload`                 | Untrusted clinical FHIR bundle / 不可信临床 FHIR 数据包                                                                                                                                                                                                                          |
| sources     | `security_adapters.scheduler_ingress.read_worker_command`            | Untrusted distributed job command / 不可信分布式任务命令                                                                                                                                                                                                                         |
| sources     | `security_adapters.scheduler_ingress.read_result_location`           | Untrusted scheduler result location / 不可信调度结果位置                                                                                                                                                                                                                         |
| sinks       | `security_adapters.vector_connector.dispatch_vector_query`           | Unparameterized vector filter / 未参数化的向量过滤表达式; `PythonVectorFilterExpression`                                                                                                                                                                                         |
| sinks       | `security_adapters.vector_connector.set_vector_endpoint`             | Vector service destination / 向量服务目标地址; `PythonVectorEndpointSSRF`                                                                                                                                                                                                        |
| sinks       | `security_adapters.vector_connector.delete_vector_collection`        | Destructive collection selector / 删除集合的租户选择器; `PythonVectorTenantAuthorization`                                                                                                                                                                                        |
| sinks       | `security_adapters.vector_connector.write_vector_snapshot`           | Snapshot output path / 快照输出路径; `PythonVectorSnapshotPath`                                                                                                                                                                                                                  |
| sinks       | `security_adapters.eval_sandbox.execute_eval_program`                | Sandbox program compilation / 沙箱程序编译; `PythonEvalProgramExecution`                                                                                                                                                                                                         |
| sinks       | `security_adapters.eval_sandbox.spawn_eval_process`                  | Evaluation subprocess command / 评测子进程命令; `PythonEvalProcessCommand`                                                                                                                                                                                                       |
| sinks       | `security_adapters.eval_sandbox.fetch_eval_artifact`                 | Remote evaluation artifact URL / 远程评测材料 URL; `PythonEvalArtifactSSRF`                                                                                                                                                                                                      |
| sinks       | `security_adapters.eval_sandbox.load_eval_fixture`                   | Local evaluation fixture path / 本地评测材料路径; `PythonEvalFixturePath`                                                                                                                                                                                                        |
| sinks       | `security_adapters.fhir_pipeline.submit_fhir_search`                 | Raw FHIR search expression / 原始 FHIR 查询表达式; `PythonFHIRSearchExpression`                                                                                                                                                                                                  |
| sinks       | `security_adapters.fhir_pipeline.select_fhir_base_url`               | FHIR server destination / FHIR 服务目标地址; `PythonFHIRBaseURLSSRF`                                                                                                                                                                                                             |
| sinks       | `security_adapters.fhir_pipeline.write_fhir_attachment`              | Clinical attachment output path / 临床附件输出路径; `PythonFHIRAttachmentPath`                                                                                                                                                                                                   |
| sinks       | `security_adapters.fhir_pipeline.render_fhir_narrative`              | HTML text node in narrative / 叙述字段 HTML 文本节点; `PythonFHIRNarrativeHTMLText`                                                                                                                                                                                              |
| sinks       | `security_adapters.fhir_pipeline.dispatch_fhir_transform`            | FHIR transform expression / FHIR 转换表达式; `PythonFHIRTransformExecution`                                                                                                                                                                                                      |
| sinks       | `security_adapters.scheduler_dispatch.schedule_worker_shell`         | Worker shell command / 工作进程 shell 命令; `PythonSchedulerShellCommand`                                                                                                                                                                                                        |
| sinks       | `security_adapters.scheduler_dispatch.set_scheduler_endpoint`        | Scheduler control endpoint / 调度器控制地址; `PythonSchedulerEndpointSSRF`                                                                                                                                                                                                       |
| sinks       | `security_adapters.scheduler_dispatch.restore_scheduler_state`       | State restore file / 状态恢复文件; `PythonSchedulerStatePath`                                                                                                                                                                                                                    |
| sinks       | `security_adapters.scheduler_dispatch.write_scheduler_result`        | Result output path / 结果输出路径; `PythonSchedulerResultPath`                                                                                                                                                                                                                   |
| sinks       | `security_adapters.scheduler_dispatch.dispatch_scheduler_expression` | Scheduler expression interpreter / 调度表达式解释器; `PythonSchedulerExpressionExecution`                                                                                                                                                                                        |
| sanitizers  | `security_adapters.vector_policy.allow_vector_collection`            | Resolve selector within authenticated tenant and require delete permission; return authorized identifier / 按认证租户解析集合并校验删除权限，仅返回已授权标识符; `ext37.python.vector-collection` → `security_adapters.vector_connector.delete_vector_collection` only / 仅此汇  |
| sanitizers  | `security_adapters.eval_policy.allow_eval_program`                   | Return only a trusted preapproved program identifier mapped to fixed sandbox code; never accept arbitrary source / 仅返回映射到固定沙箱代码的可信预审程序标识符，拒绝任意代码; `ext37.python.eval-program` → `security_adapters.eval_sandbox.execute_eval_program` only / 仅此汇 |
| sanitizers  | `security_adapters.eval_policy.authorize_eval_artifact_url`          | Return canonical HTTPS URL with fixed host allowlist, DNS/IP and redirect checks at fetch time / 返回规范 HTTPS URL，获取时执行固定主机白名单、DNS/IP 与重定向检查; `ext37.python.eval-artifact-url` → `security_adapters.eval_sandbox.fetch_eval_artifact` only / 仅此汇        |
| sanitizers  | `security_adapters.fhir_policy.resolve_fhir_attachment_path`         | Return tenant-rooted canonical output path; reject traversal and enforce symlink-safe open / 返回租户目录内规范路径，拒绝目录穿越并在打开时防范符号链接; `ext37.python.fhir-attachment-path` → `security_adapters.fhir_pipeline.write_fhir_attachment` only / 仅此汇             |
| sanitizers  | `security_adapters.fhir_policy.encode_fhir_narrative_text`           | Encode HTML text metacharacters; valid only for a text node, never markup, attributes or script / 转义 HTML 文本元字符，仅适用于文本节点，不适用于标记、属性或脚本; `ext37.python.fhir-narrative-text` → `security_adapters.fhir_pipeline.render_fhir_narrative` only / 仅此汇   |
| sanitizers  | `security_adapters.scheduler_policy.allow_worker_command`            | Return a fixed command from an authenticated job allowlist with no interpolated shell fragments / 仅从已认证任务白名单返回固定命令，禁止插入 shell 片段; `ext37.python.worker-command` → `security_adapters.scheduler_dispatch.schedule_worker_shell` only / 仅此汇              |

### Java

| Kind / 类型 | Signature / 签名                                                            | Contract / 契约                                                                                                                                                                                                                 |
| ----------- | --------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| sources     | `org.example.securityadapters.BankingIngress / readIso20022Envelope`        | Untrusted ISO20022 envelope / 不可信 ISO20022 报文                                                                                                                                                                              |
| sources     | `org.example.securityadapters.BankingIngress / readBankingAccountSelector`  | Untrusted banking account selector / 不可信银行账户选择器                                                                                                                                                                       |
| sources     | `org.example.securityadapters.GatewayIngress / readGatewayRouteTarget`      | Untrusted gateway route target / 不可信网关路由目标                                                                                                                                                                             |
| sources     | `org.example.securityadapters.IamIngress / readIamTenantSelector`           | Untrusted IAM tenant selector / 不可信 IAM 租户选择器                                                                                                                                                                           |
| sources     | `org.example.securityadapters.IamIngress / readIamPolicyDocument`           | Untrusted authorization policy / 不可信授权策略文档                                                                                                                                                                             |
| sources     | `org.example.securityadapters.SbomIngress / readSbomUploadLocation`         | Untrusted SBOM upload location / 不可信 SBOM 上传位置                                                                                                                                                                           |
| sinks       | `org.example.securityadapters.BankingBoundary / parseIso20022Envelope`      | XML parser boundary; harden parser separately / XML 解析边界，解析器加固需另行实施; `JavaIso20022XML`                                                                                                                           |
| sinks       | `org.example.securityadapters.BankingBoundary / executeLedgerStatement`     | Raw ledger SQL statement / 原始账本 SQL 语句; `JavaLedgerSQL`                                                                                                                                                                   |
| sinks       | `org.example.securityadapters.BankingBoundary / postSettlementInstruction`  | Settlement instruction requiring authorization / 需授权的结算指令; `JavaSettlementAuthorization`                                                                                                                                |
| sinks       | `org.example.securityadapters.BankingBoundary / selectBankingBackend`       | Core banking backend URL / 核心银行后端 URL; `JavaBankingBackendSSRF`                                                                                                                                                           |
| sinks       | `org.example.securityadapters.BankingBoundary / writeSettlementArchive`     | Settlement archive output path / 结算归档输出路径; `JavaSettlementArchivePath`                                                                                                                                                  |
| sinks       | `org.example.securityadapters.GatewayBoundary / forwardGatewayRequest`      | Reactive gateway outbound destination / 响应式网关出站目标; `JavaGatewayForwardSSRF`                                                                                                                                            |
| sinks       | `org.example.securityadapters.GatewayBoundary / compileGatewayExpression`   | Gateway expression compilation / 网关表达式编译; `JavaGatewayExpression`                                                                                                                                                        |
| sinks       | `org.example.securityadapters.GatewayBoundary / renderGatewayErrorText`     | Gateway error HTML text node / 网关错误 HTML 文本节点; `JavaGatewayErrorHTMLText`                                                                                                                                               |
| sinks       | `org.example.securityadapters.GatewayBoundary / loadGatewayKeyStore`        | Gateway keystore input path / 网关密钥库输入路径; `JavaGatewayKeyStorePath`                                                                                                                                                     |
| sinks       | `org.example.securityadapters.IamBoundary / applyTenantAuthorizationPolicy` | Tenant policy mutation / 租户策略变更; `JavaTenantPolicyAuthorization`                                                                                                                                                          |
| sinks       | `org.example.securityadapters.IamBoundary / assignTenantRoleBinding`        | Tenant role assignment / 租户角色分配; `JavaTenantRoleAuthorization`                                                                                                                                                            |
| sinks       | `org.example.securityadapters.IamBoundary / dispatchTenantAdminQuery`       | Raw tenant administration query / 原始租户管理查询; `JavaTenantAdminQuery`                                                                                                                                                      |
| sinks       | `org.example.securityadapters.IamBoundary / setTenantMetadataEndpoint`      | Tenant metadata destination / 租户元数据目标地址; `JavaTenantMetadataSSRF`                                                                                                                                                      |
| sinks       | `org.example.securityadapters.IamBoundary / exportTenantAuditFile`          | Tenant audit export path / 租户审计导出路径; `JavaTenantAuditPath`                                                                                                                                                              |
| sinks       | `org.example.securityadapters.SbomBoundary / resolveSbomRepositoryUrl`      | SBOM component repository URL / SBOM 组件仓库 URL; `JavaSbomRepositorySSRF`                                                                                                                                                     |
| sinks       | `org.example.securityadapters.SbomBoundary / readSbomArchiveEntry`          | SBOM extracted entry path / SBOM 解包条目路径; `JavaSbomArchiveEntryPath`                                                                                                                                                       |
| sinks       | `org.example.securityadapters.SbomBoundary / executeSbomBuildHook`          | SBOM build hook command / SBOM 构建钩子命令; `JavaSbomBuildCommand`                                                                                                                                                             |
| sinks       | `org.example.securityadapters.SbomBoundary / writeSbomExportDocument`       | SBOM document output path / SBOM 文档输出路径; `JavaSbomExportPath`                                                                                                                                                             |
| sanitizers  | `org.example.securityadapters.BankingPolicy / allowBankingBackend`          | Allow canonical banking HTTPS endpoint; enforce resolved IP and redirects at connection time / 白名单校验规范银行 HTTPS 地址，连接时校验解析 IP 与重定向; `ext37.java.banking-backend` → `selectBankingBackend` only / 仅此汇   |
| sanitizers  | `org.example.securityadapters.BankingPolicy / resolveSettlementArchivePath` | Resolve below authenticated tenant archive root and enforce symlink-safe creation / 解析到认证租户归档根目录内，创建时防范符号链接; `ext37.java.settlement-path` → `writeSettlementArchive` only / 仅此汇                       |
| sanitizers  | `org.example.securityadapters.GatewayPolicy / encodeGatewayErrorText`       | HTML text encoding only; never authorize a route or escape script / 仅进行 HTML 文本编码，不用于路由授权或脚本转义; `ext37.java.gateway-error-text` → `renderGatewayErrorText` only / 仅此汇                                    |
| sanitizers  | `org.example.securityadapters.IamPolicy / authorizeTenantPolicy`            | Bind policy to authenticated tenant and current actor permissions; return approved document / 将策略绑定到认证租户和当前用户权限，仅返回批准文档; `ext37.java.tenant-policy` → `applyTenantAuthorizationPolicy` only / 仅此汇   |
| sanitizers  | `org.example.securityadapters.SbomPolicy / allowSbomRepositoryUrl`          | Repository HTTPS allowlist with DNS/IP, credentials and redirect enforcement / 仓库 HTTPS 白名单及 DNS/IP、凭据、重定向约束; `ext37.java.sbom-repository-url` → `resolveSbomRepositoryUrl` only / 仅此汇                        |
| sanitizers  | `org.example.securityadapters.SbomPolicy / resolveSbomArchivePath`          | Canonical tenant extraction root containment; reject traversal and symlinks before read / 读取前校验规范路径位于租户解包根目录内，拒绝目录穿越和符号链接; `ext37.java.sbom-archive-path` → `readSbomArchiveEntry` only / 仅此汇 |

## Activation / 启用

Both packs use existing checkers and add no registry/default changes. Example
local Java CLI config (supply application entrypoints as appropriate):

两种规则使用现有检查器，不修改注册表或默认配置。Java 本地配置示例：

```json
{
  "language": "java",
  "analyzer": "JavaAnalyzer",
  "checkerIds": ["taint_flow_java_input", "sanitizer"],
  "checkerPackIds": [],
  "loadDefaultRule": false,
  "loadExternalRule": true
}
```

```powershell
node --require tsx/cjs src/main.ts --configFilePath scan.json --ruleConfigFile resource/example-rule-config/rule_config_java_extended_ext37.json --report logs/ext37-java --workerCount 1 path/to/project
```

For Python use `PythonAnalyzer`, `language: "python"`, checker
`taint_flow_python_input` and the Python pack. Linux requires real executable
`uast4py` via `--uastSDKPath`. The test inserts custom entrypoints only into
temporary rule copies and never executes fixture programs.

Python 需切换对应分析器、语言、检查器与规则文件，并配置实际应用入口。
测试仅在临时规则副本中插入入口，所有样例只进行静态分析。

## Global audit / 全局审计

The suite reads every tracked JSON in `../../worktrees/baseline`, every
added/modified/renamed JSON from all 103 PR1–PR103 commits in
`../../pr-deliverables/GIT_MANIFEST.json`, and all tracked/nonignored untracked
JSON in sibling `../pr108` when present. Git `diff-tree -M --diff-filter=AMR`
determines changed paths; the manifest file lists are not assumed complete.
Reference trees are only read.

测试动态只读基线全部跟踪 JSON、清单全部 103 个提交的新增/修改/重命名 JSON，
以及存在的 PR108。文件列表从 Git 获取，不依赖清单中手填文件列表。

New rules must be unique under independent `(kind, fsig)`, `(calleeType, fsig)`,
`('source', path)` and sanitizer `id` projections. Changing language, receiver,
checker, scope, attribute or arguments cannot disguise a duplicate. The 60 rules
add 132 distinct projections. The capture contains 105 rows, 1,304 JSON inputs,
170 rule-bearing documents, 6,354 rule observations and 6,632 unique projections.
Historical repetitions are collapsed.

各投影分别去重，不能通过更换语言、类型、参数、检查器或作用域掩盖重复。
新增规则内部及相对历史均无冲突；历史重复观察合并为集合。

An embedded gzip snapshot preserves exact keys, commit receipts and rule-document
hashes. Uncompressed bytes are SHA-256 verified before JSON parsing. An absent
manifest uses the snapshot unless `YASA_REQUIRE_ALL_REFERENCES=1`. A present
malformed/incomplete manifest, inaccessible commit or changed immutable receipt
fails closed. The known empty `resource/checker/lib-arg-to-this-sid-blacklist.json`
is the only allowed unparsed historical input. Live sibling additions are scanned
again; captured sibling keys remain protected when that sibling disappears.
The snapshot covers capture-time history; later additions need current history.

快照先验证 SHA-256 再解析，记录完整投影、提交回执和规则文档哈希。清单缺失可回退，
严格模式必须读取实时历史；存在但损坏或不完整的清单不能静默回退。相邻工作树每次
重新扫描，其消失后仍保留捕获身份。后续新增提交需要最新历史继续审计。

## Windows reproduction / Windows 复现

Use installed dependencies or create a temporary junction if none exists:

使用已安装依赖；仅当依赖目录不存在时创建临时 junction：

```powershell
New-Item -ItemType Junction -Path node_modules -Target ../../YASA-Engine/node_modules
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
$env:YASA_EXT37_LANGUAGE = 'java'
$env:YASA_REQUIRE_ALL_REFERENCES = '1'
node --require tsx/cjs -e "const Mocha=require('mocha');const m=new Mocha({timeout:900000,reporter:'json'});m.addFile('test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch37.ts');m.run(n=>{process.exitCode=n?1:0});"
npx.cmd prettier --check resource/example-rule-config/rule_config_python_extended_ext37.json resource/example-rule-config/rule_config_java_extended_ext37.json test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch37.ts docs/guide/extended-python-java-ruleconfigs-batch37.md
```

Default native selection is Java on Windows, Python on Linux.
`YASA_EXT37_LANGUAGE=schema` runs audit/schema/real-loader tests without CLI scans.
For the actual missing-manifest fallback set `YASA_PR107_MANIFEST` to a nonexistent
temporary path, unset `YASA_REQUIRE_ALL_REFERENCES` and select schema.

默认 Windows 选择 Java，Linux 选择 Python。schema 模式仅执行共享校验。
设置不存在的临时清单路径并取消严格模式可验证真正的缺失清单回退。

Each language has 107 cases covering every rule, constant inputs, reassignment,
ignored sanitizer returns, wrong contexts/qualifiers/arities, and every sink's
unselected context argument. Three fresh real CLI processes use production rules,
remove sources, and remove sanitizers. Assertions check exact counts and tags,
completed summaries, all entrypoints, SARIF 2.1.0, attributes, source-to-sink
snippets and locations. No parser/report is mocked. Tests verify rule matching;
they do not validate application adapter implementations.

每种语言 107 个样例覆盖全部规则与对照组。三个真实 CLI 进程分别加载正式规则、
移除源、移除净化器，核验数量、标签、入口、SARIF 属性、位置和完整污点轨迹。
没有模拟解析器或报告，也不以规则测试代替应用封装实现审计。

## WSL Python reproduction / WSL Python 复现

When a Linux uast4py runtime is available, run the exported harness after Windows.
It is written to `logs/pr107-validation-artifacts/run-linux.sh`. Default runtime:
`../../worktrees-wave20/pr61/logs/pr61-validation-artifacts/linux-runtime.tar.gz`.
Override using `YASA_LINUX_RUNTIME_ARCHIVE`; optionally supply a parser with
`YASA_LINUX_UAST4PY`. Existing runtime archives are read-only.

存在 Linux uast4py 时运行 Windows 测试导出的脚本，可通过环境变量指定其他运行时
或真实解析器。已有归档仅只读使用。

Package exact checkout inputs and hashes:

打包当前检出内容并记录哈希：

```powershell
@'
import hashlib,json,pathlib,tarfile
root=pathlib.Path.cwd(); out=root/'logs/pr107-validation-artifacts'; hashes={}
with tarfile.open(out/'linux-inputs.tar.gz','w:gz') as archive:
    for name in ['src','resource','package.json','tsconfig.json',
                 'test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch37.ts']:
        target=root/name; archive.add(target,arcname=name)
        for file in ([target] if target.is_file() else target.rglob('*')):
            if file.is_file():
                hashes[file.relative_to(root).as_posix()]=hashlib.sha256(file.read_bytes()).hexdigest()
(out/'linux-input-sha256.json').write_text(json.dumps(hashes,indent=2),encoding='utf-8')
'@ | python -
wsl.exe -d Ubuntu-24.04 -u root -- bash logs/pr107-validation-artifacts/run-linux.sh
```

The harness mounts private mode-0700 tmpfs inside this checkout's logs, extracts
Linux Node/dependencies/esbuild/uast4py, verifies input hashes and runs the same
programmatic Mocha suite with real `PythonAnalyzer`/`uast4py` and live reference
paths. `trap cleanup EXIT` copies reports back and unmounts tmpfs. Unmount failure
fails validation. Check `wsl-cleanup.json` before deleting logs.

脚本在本工作树日志目录挂载私有 tmpfs，校验输入哈希，使用真实 Python CLI 与
uast4py，并设置实时历史路径。退出陷阱保存报告后卸载；卸载失败视为验证失败。

## Cleanup and scope / 清理与边界

Preserve needed reports, verify the WSL private mount is gone, and remove only
temporary validation directories. Delete a verified temporary node_modules
junction nonrecursively; never recursively remove linked dependencies.

先保存报告并确认 WSL 已卸载，仅清理验证产生的临时目录；junction 必须非递归删除。

```powershell
[System.IO.Directory]::Delete((Join-Path (Get-Location) 'node_modules'))
Remove-Item -LiteralPath ./report, ./logs -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item Env:YASA_EXT37_LANGUAGE, Env:YASA_REQUIRE_ALL_REFERENCES, Env:YASA_PR107_MANIFEST -ErrorAction SilentlyContinue
```

These contracts do not implement protocol validation, XML parser hardening,
sandbox isolation, live authorization, race-free filesystem operations or network
policy. Production wrappers must enforce the stated requirements at operation
time. Tests analyze harmless symbolic strings and invoke no external service.

本规则不实现协议校验、XML 解析器加固、沙箱隔离、实时授权、文件系统竞态防护或
网络策略。这些要求必须在实际操作边界落实；测试仅静态分析普通字符串，
不执行任何外部服务、金融操作、权限变更或 shell。
