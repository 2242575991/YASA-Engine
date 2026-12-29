# Extended JS/TS security RuleConfigs — batch 17 / JS/TS 扩展安全规则（第 17 批）

Two opt-in packs add 60 rules: each contains 6 sources, 18 sinks and 6 contextual return-value sanitizers. Both use the existing `taint_flow_js_input` checker. No registry or default configuration changes are required.

两个按需加载的规则包共新增 60 条规则；每包含 6 条 source、18 条 sink 和 6 条上下文返回值 sanitizer。沿用现有 `taint_flow_js_input`，不修改注册表或默认配置。

## Loading / 加载

Pass either JSON file with `--ruleConfigFile`. Enable `taint_flow_js_input` and `sanitizer`, and use `JavaScriptAnalyzer` for both `.js` and `.ts`. The rule file declares only `checkerIds: ["taint_flow_js_input"]`; sanitizer execution is enabled in the CLI checker list. These packs can also be combined as two objects in a caller-owned RuleConfig.

通过 `--ruleConfigFile` 指定任一 JSON；CLI 检查器列表开启 `taint_flow_js_input` 与 `sanitizer`。JavaScript、TypeScript 均使用 `JavaScriptAnalyzer`。规则文件仅声明输入污点检查器；sanitizer 由 CLI 开启。若需同时使用，可在自己的配置中组合两个对象。

```json
{
  "analyzer": "JavaScriptAnalyzer",
  "language": "javascript",
  "checkerIds": ["taint_flow_js_input", "sanitizer"],
  "checkerPackIds": [],
  "loadDefaultRule": false,
  "loadExternalRule": true
}
```

```powershell
node --require tsx/cjs src/main.ts --configFilePath ./cli.json --ruleConfigFile resource/example-rule-config/rule_config_js_runtime_extended_ext17a.json --analyzer JavaScriptAnalyzer ./project
```

For the data pack, use `resource/example-rule-config/rule_config_js_data_extended_ext17b.json`. All argument indices below are zero-based. `argNum: -1` permits optional trailing arguments; it does not select every argument.

数据包路径为 `resource/example-rule-config/rule_config_js_data_extended_ext17b.json`。下表参数位置从 0 开始；`argNum: -1` 允许可选尾参，不代表选择所有参数。

## Binding and scope / 绑定与作用域

Function signatures match the written JavaScript member chain, rather than proving package provenance. Preserve the documented local binding names, or adapt a copy for your application. Source paths are explicit integration conventions: bind the corresponding variables to the actual boundary objects. These packs do not discover Electron, queue, GraphQL or SSR entrypoints automatically. Configure application entrypoints separately. Sources apply to all files/functions, so enable them only where those objects are untrusted.

函数签名匹配源码成员链，不证明导入包的真实身份。请保留表中本地绑定名，或在自己的副本中适配。source 是明确的集成约定，需把对应变量绑定到真实信任边界对象；规则包不自动发现 Electron、队列、GraphQL 或 SSR 入口。请独立配置入口，仅在对应对象确属不可信输入时启用 source。

Search requests, queue destinations, build options and desktop item selection are review boundaries, not proof of an exploitable vulnerability. Whole-object sinks conservatively include all nested fields: Kafka message contents or ordinary search text may therefore produce findings even when authorization is correct. Worker constructors select module URLs; `Deno.Command` selects an executable. A subprocess finding does not imply shell interpretation.

搜索请求、队列目标、构建选项及桌面路径属于需审查的边界，不等同于已证实漏洞。整对象 sink 保守地包含全部嵌套字段，因此授权正确的 Kafka 消息正文或普通搜索文本也可能告警。Worker 构造器关注模块 URL，`Deno.Command` 关注可执行文件选择；子进程告警不代表存在 shell 解释。

## Runtime pack / 运行时包

`resource/example-rule-config/rule_config_js_runtime_extended_ext17a.json`

The source bindings represent an Electron IPC sender-frame URL, parent-provided worker initialization data, a service-worker request URL, cross-context MessagePort data, an Electron protocol request URL and externally supplied build CLI options.

source 分别表示 Electron IPC 发送方 frame URL、父线程提供的 worker 初始数据、Service Worker 请求 URL、跨上下文 MessagePort 数据、Electron 协议处理请求 URL，以及外部提供的构建 CLI 选项。

| Source path                    |
| ------------------------------ |
| `ipcMainEvent.senderFrame.url` |
| `workerData`                   |
| `fetchEvent.request.url`       |
| `messagePortEvent.data`        |
| `electronProtocolRequest.url`  |
| `buildCliOptions.define`       |

| Sink signature                                 | Arguments | Attribute                          | Context ID suffix |
| ---------------------------------------------- | --------- | ---------------------------------- | ----------------- |
| `electron.shell.openPath`                      | `0`       | `NodejsRuntimeDesktopPath`         | `desktop-path`    |
| `electron.shell.showItemInFolder`              | `0`       | `NodejsRuntimeDesktopPath`         | `desktop-path`    |
| `webContents.downloadURL`                      | `0`       | `NodejsRuntimeDownloadTarget`      | `download-url`    |
| `webContents.executeJavaScriptInIsolatedWorld` | `1`       | `NodejsRuntimeCodeSource`          | `script-source`   |
| `webContents.insertCSS`                        | `0`       | `NodejsRuntimeStyleSource`         | `style-source`    |
| `webContents.send`                             | `0`       | `NodejsRuntimeIpcChannel`          | `ipc-channel`     |
| `ipcRenderer.send`                             | `0`       | `NodejsRuntimeIpcChannel`          | `ipc-channel`     |
| `ipcRenderer.invoke`                           | `0`       | `NodejsRuntimeIpcChannel`          | `ipc-channel`     |
| `Bun.spawn`                                    | `0`       | `NodejsRuntimeExecutableSelection` | —                 |
| `Bun.spawnSync`                                | `0`       | `NodejsRuntimeExecutableSelection` | —                 |
| `Deno.Command`                                 | `0`       | `NodejsRuntimeExecutableSelection` | —                 |
| `Deno.writeTextFile`                           | `0`       | `NodejsRuntimeFilesystemPath`      | —                 |
| `Deno.open`                                    | `0`       | `NodejsRuntimeFilesystemPath`      | —                 |
| `esbuild.build`                                | `0`       | `NodejsRuntimeBuildOptions`        | `build-options`   |
| `esbuild.transform`                            | `0`       | `NodejsRuntimeCodeSource`          | `script-source`   |
| `rollup.rollup`                                | `0`       | `NodejsRuntimeBuildOptions`        | `build-options`   |
| `Worker`                                       | `0`       | `NodejsRuntimeWorkerModule`        | —                 |
| `SharedWorker`                                 | `0`       | `NodejsRuntimeWorkerModule`        | —                 |

| Sanitizer ID              | Signature                            | Required contract                                                                     |
| ------------------------- | ------------------------------------ | ------------------------------------------------------------------------------------- |
| `ext17a.js.desktop-path`  | `runtimePolicy.confinedDesktopPath`  | Canonical allowlisted path, filesystem confinement, symlink and authorization checks. |
| `ext17a.js.download-url`  | `runtimePolicy.allowedDownloadUrl`   | Authorized HTTPS target with host, address and redirect checks.                       |
| `ext17a.js.script-source` | `runtimePolicy.approvedScriptSource` | Deployment-owned script selected from a finite catalog.                               |
| `ext17a.js.style-source`  | `runtimePolicy.approvedStyleSheet`   | Deployment-owned stylesheet selected from a finite catalog.                           |
| `ext17a.js.ipc-channel`   | `runtimePolicy.allowedIpcChannel`    | Exact channel authorized for the sender and operation.                                |
| `ext17a.js.build-options` | `runtimePolicy.approvedBuildOptions` | Fresh trusted options with fixed plugins, roots and define values.                    |

## Data pack / 数据包

`resource/example-rule-config/rule_config_js_data_extended_ext17b.json`

The source bindings represent Kafka/AMQP headers, decoded Redis Streams fields, GraphQL execution variables, the Vike original request URL and Meilisearch formatted search-hit fields. Stored and formatted data remain untrusted when their producers are untrusted.

source 分别表示 Kafka/AMQP 消息头、Redis Streams 解码字段、GraphQL 执行变量、Vike 原始请求 URL，以及 Meilisearch 格式化搜索结果字段。上游不可信时，存储或格式化不改变其信任等级。

| Source path                           |
| ------------------------------------- |
| `kafkaMessage.headers`                |
| `amqpMessage.properties.headers`      |
| `redisStreamEntry.message`            |
| `graphqlExecutionArgs.variableValues` |
| `ssrRequestContext.urlOriginal`       |
| `searchHit._formatted`                |

| Sink signature              | Arguments | Attribute                    | Context ID suffix   |
| --------------------------- | --------- | ---------------------------- | ------------------- |
| `betterSqlite.prepare`      | `0`       | `NodejsDataSqlStatement`     | `sql-statement`     |
| `libsqlClient.execute`      | `0`       | `NodejsDataSqlStatement`     | `sql-statement`     |
| `sqlJsDatabase.exec`        | `0`       | `NodejsDataSqlStatement`     | `sql-statement`     |
| `sqliteDatabase.all`        | `0`       | `NodejsDataSqlStatement`     | `sql-statement`     |
| `opensearchClient.search`   | `0`       | `NodejsDataSearchRequest`    | `search-request`    |
| `solrClient.search`         | `0`       | `NodejsDataSearchRequest`    | `search-request`    |
| `algoliaClient.search`      | `0`       | `NodejsDataSearchRequest`    | `search-request`    |
| `rabbitChannel.publish`     | `0, 1`    | `NodejsDataQueueDestination` | `queue-destination` |
| `rabbitChannel.sendToQueue` | `0`       | `NodejsDataQueueDestination` | `queue-destination` |
| `natsConnection.publish`    | `0`       | `NodejsDataQueueDestination` | `queue-destination` |
| `kafkaProducer.send`        | `0`       | `NodejsDataQueueDestination` | `queue-destination` |
| `liquidEngine.parse`        | `0`       | `NodejsDataTemplateSource`   | `template-source`   |
| `doT.compile`               | `0`       | `NodejsDataTemplateSource`   | `template-source`   |
| `twig.twig`                 | `0`       | `NodejsDataTemplateSource`   | `template-source`   |
| `marko.load`                | `0`       | `NodejsDataSsrModule`        | `ssr-module`        |
| `viteServer.ssrLoadModule`  | `0`       | `NodejsDataSsrModule`        | `ssr-module`        |
| `undici.stream`             | `0`       | `NodejsDataOutboundTarget`   | `network-url`       |
| `wretch`                    | `0`       | `NodejsDataOutboundTarget`   | `network-url`       |

| Sanitizer ID                  | Signature                            | Required contract                                                           |
| ----------------------------- | ------------------------------------ | --------------------------------------------------------------------------- |
| `ext17b.js.sql-statement`     | `dataPolicy.approvedSqlStatement`    | Fixed authorized SQL statement; bind data values separately.                |
| `ext17b.js.search-request`    | `dataPolicy.approvedSearchRequest`   | Trusted request with tenant scope, index and query structure set by policy. |
| `ext17b.js.queue-destination` | `dataPolicy.allowedQueueDestination` | Exact queue, topic or subject authorized for the current principal.         |
| `ext17b.js.template-source`   | `dataPolicy.approvedTemplateSource`  | Deployment-owned template selected from a finite catalog.                   |
| `ext17b.js.ssr-module`        | `dataPolicy.allowedSsrModule`        | Fixed deployed module identifier, with no traversal or remote imports.      |
| `ext17b.js.network-url`       | `dataPolicy.allowedNetworkUrl`       | Authorized scheme, host, resolved address, port and redirect targets.       |

## Sanitizer contracts / 净化契约

All twelve `runtimePolicy.*` / `dataPolicy.*` functions are application-owned contracts, not functions supplied by Node.js or this patch. Implement and audit each before enabling its ID; otherwise remove the matching `sanitizerIds`. Each accepts exactly one argument, rejects unauthorized values and returns a trusted result. Renaming a function, encoding strings, calling `path.normalize`, parsing a URL or returning the input unchanged does not satisfy these contracts.

这 12 个策略函数属于应用自行实现的契约，并非 Node.js 或本补丁提供的函数。启用 ID 前必须实现并审计；否则应删除对应 `sanitizerIds`。每个函数恰好接收一个参数，拒绝未授权值，并返回可信结果。改名、字符串编码、普通路径规范化、仅解析 URL 或原样返回均不满足契约。

Prefer a finite mapping from an untrusted selector to an immutable, deployment-owned value. A script-source contract, for example, selects fixed code:

优先把不可信选择键映射为部署时固定的值。例如脚本契约只返回固定代码：

```js
const scripts = Object.freeze({ health: 'void 0' })
const runtimePolicy = {
  approvedScriptSource(selector) {
    if (typeof selector !== 'string' || !Object.hasOwn(scripts, selector)) {
      throw new Error('Unapproved script selector')
    }
    return scripts[selector]
  },
}
```

Use equivalent fixed catalogs for templates and SSR modules. SQL contracts select fixed statements with values bound separately; they do not make arbitrary SQL safe. Queue/IPC contracts authorize the current sender and destination. Network policies handle resolved addresses and redirects. Build policies construct fresh trusted options without retaining caller-supplied plugins or executable hooks. Desktop paths require filesystem confinement and authorization.

模板与 SSR 模块使用同类固定目录。SQL 契约选择固定语句，数据值单独绑定，不能使任意 SQL 变安全。队列/IPC 契约检查调用者与目标权限；网络契约检查解析地址及重定向；构建契约重新构造可信配置，不保留输入插件或执行钩子；桌面路径满足文件系统约束与授权。

All rules use `FunctionCallSanitizer`, `SANITIZER.FILTER_BY_FUNCTIONCALL`, `argNum: 1`, `args: ["0"]`. Only captured return values carry matching evidence. Ignored returns, extra arguments and different sink contexts remain untagged. A tag records a configured contract, not proof that its implementation is correct. This base engine retains tagged findings and can duplicate evidence tags; the tests assert the raw report.

规则均使用返回值型 `FunctionCallSanitizer`，仅被使用的返回值携带对应上下文证据。忽略返回值、额外参数、上下文不匹配时不应携带证据。tag 表示命中配置契约，不证明其实现正确。当前基线仍输出带 tag 的 finding，并可能产生重复证据；测试核对原始报告。

## Historical deduplication / 历史去重

The test reads every tracked baseline JSON and derives every added, modified or renamed JSON path from all 76 manifest commits using Git. It also scans every tracked/untracked nonignored JSON in sibling PR78 when present, read-only. Manifest file lists do not limit the scan. Every JSON contributes a normalized-content receipt, including the known invalid `resource/checker/lib-arg-to-this-sid-blacklist.json`, whose path is explicitly recorded.

测试读取 baseline 所有已跟踪 JSON，并从全部 76 个 manifest 提交的 Git 差异中动态枚举新增、修改、重命名 JSON；PR78 存在时只读扫描其所有已跟踪及未忽略的未跟踪 JSON。不以 manifest 文件列表缩小范围。所有 JSON 均计入标准化内容收据；已知无效的 blacklist JSON 也明确记录路径。

Each new rule is checked independently against `(kind, fsig)`, `(calleeType, fsig)`, `('source', path)` and sanitizer ID projections, including empty receivers and across languages. Changing attributes, arguments, scopes or checker IDs cannot hide reuse. The two packs also have disjoint internal identities.

分别检查规则类型/签名、接收者/签名、source 路径与 sanitizer ID，包括空接收者和跨语言规则；修改属性、参数、作用域或 checker ID 不能掩盖复用。两包之间也独立去重。

The embedded gzip snapshot holds all observed projections and per-reference receipts, with SHA-256 checks of compressed bytes, decoded bytes and the semantic inventory. It is used only when the manifest is absent. A present but incomplete/corrupt manifest or inaccessible Git object fails. `YASA_REQUIRE_ALL_REFERENCES=1` forbids fallback. `YASA_PR77_MANIFEST`, `YASA_PR77_REPOSITORY` and `YASA_BASELINE_ROOT` relocate the live references. The optional sibling is resolved relative to this worktree. Fallback mode also scans a currently available sibling; the snapshot retains observed sibling projections if that checkout disappears.

内嵌 gzip 快照包含全部已观察投影和逐引用收据，对压缩字节、解压字节及语义集合做 SHA-256 校验。仅 manifest 缺失时回退；manifest 损坏、不完整或 Git 对象不可读会失败。`YASA_REQUIRE_ALL_REFERENCES=1` 禁止回退。上述环境变量可重定位实时引用；可选 sibling 按当前工作树相对路径解析；其已观察投影在 sibling 消失后仍保留于快照。

## Verification / 验证

Fixture programs are parsed only. For each pack, both `.js` and `.ts` run the identical 162-case matrix in fresh production CLI processes: 108 source/sink pairs, 18 constant controls, 6 captured returns, 6 wrong contexts, 6 ignored returns, 6 wrong arities, 6 constant-return controls and 6 unselected-argument controls. Three modes per project give twelve CLI scans total.

fixture 仅供解析。每包的 JS、TS 分别覆盖同样的 162 个用例：108 个 source/sink 组合、18 个常量对照、6 个捕获返回值、6 个错误上下文、6 个忽略返回值、6 个错误参数数、6 个常量返回值对照和 6 个未选参数对照。每个项目运行配置版、去 source 版和去 sanitizer 版，共 12 次真实 CLI 扫描。

On this base, each configured project produces 138 raw findings (12 tagged), the sources-removed mode produces 0, and the sanitizers-removed mode produces 132 untagged findings. Every one of the 30 clean controls stays at zero in all modes. Assertions verify SARIF 2.1.0, exact sink signature/attribute/line, ordered source-to-sink locations and snippets, exact contextual tag IDs and multiplicities, and JS/TS parity. Zero-result scans use the completed scan summary because the engine may omit empty SARIF files.

此基线每个配置项目输出 138 个原始 finding，其中 12 个带 tag；去 source 后为 0；去 sanitizer 后为 132 个无 tag finding。全部 30 个干净对照在三种模式下均为 0。断言核对 SARIF 版本、sink 签名/属性/行号、有序数据流位置与片段、上下文 ID 和重复次数及 JS/TS 一致性。空结果允许引擎不生成 SARIF，但必须有已完成的零结果扫描摘要。

```powershell
$env:YASA_REQUIRE_ALL_REFERENCES = "1"
node --require tsx/cjs -e "const Mocha = require('mocha'); const m = new Mocha({ timeout: 1800000 }); m.addFile('test/rules-basic-handler/test-extended-js-security-ruleconfigs-batch17.ts'); m.run(f => process.exitCode = f ? 1 : 0);"
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
npx.cmd prettier --check resource/example-rule-config/rule_config_js_runtime_extended_ext17a.json resource/example-rule-config/rule_config_js_data_extended_ext17b.json test/rules-basic-handler/test-extended-js-security-ruleconfigs-batch17.ts docs/guide/extended-js-security-ruleconfigs-batch17.md
```

Windows Node v26 uses programmatic Mocha as shown above. `npx.cmd` avoids PowerShell script execution-policy restrictions. Temporarily junction `node_modules` to `../../YASA-Engine/node_modules` for contest testing; remove the junction itself and generated `report/` / `logs/` before committing. Artifacts are written under `logs/pr77-validation-artifacts`. Never recursively delete the dependency-junction target.

Windows Node v26 使用上面的 Mocha 程序式调用；`npx.cmd` 避免 PowerShell 脚本执行策略限制。竞赛工作树临时建立依赖 junction；提交前删除 junction 本身及生成的 `report/`、`logs/`。验证产物位于 `logs/pr77-validation-artifacts`，不可递归删除 junction 指向的依赖目录。

## API references / API 参考

- [Electron webContents](https://www.electronjs.org/docs/latest/api/web-contents) documents script/CSS arguments and IPC channels; [Electron shell](https://www.electronjs.org/docs/latest/api/shell) documents desktop path selection.
- [esbuild API](https://esbuild.github.io/api/) and [Rollup JavaScript API](https://rollupjs.org/javascript-api/) describe build/transform options.
- [NATS subjects](https://docs.nats.io/concepts/subjects) describes routing subjects separately from message payloads.
- [Undici API](https://github.com/nodejs/undici/blob/main/README.md) documents stream URL/options/factory positions.
