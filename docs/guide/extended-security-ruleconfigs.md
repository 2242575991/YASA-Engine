# Extended security RuleConfig packs / 扩展安全规则包

These opt-in packs model Java/Spring, JavaScript web applications, and PHP frameworks using YASA's existing RuleConfig loader. They add 57 distinct entries: 18 Java, 19 JavaScript, and 20 PHP source, sink, and sanitizer rules. No checker registry or existing pack needs to change.

这三个可选规则包通过 YASA 现有的 RuleConfig 加载器支持 Java/Spring、JavaScript Web 应用及 PHP 框架，共包含 57 条独立规则（Java 18 条、JavaScript 19 条、PHP 20 条）。无需修改检查器注册表或现有规则包。

## CLI usage / 命令行用法

Run from the repository root with its dependencies installed. Replace the quoted source directories with your project paths. These commands select the language's production taint checker **and** the sanitizer checker; loading a JSON file alone does not enable either checker.

在仓库根目录安装依赖后执行以下命令，将引号中的源代码目录替换为实际项目路径。命令显式启用对应语言的生产污点检查器和 `sanitizer` 检查器；仅指定 JSON 文件不会自动启用检查器。

```sh
node -r ./node_modules/tsx/dist/cjs/index.cjs src/main.ts "./examples/java-app" --language java --analyzer JavaAnalyzer --checkerIds taint_flow_java_input,sanitizer --entrypointMode BOTH --ruleConfigFile resource/example-rule-config/rule_config_java_spring_security_ext.json --report ./report/java-security-ext

node -r ./node_modules/tsx/dist/cjs/index.cjs src/main.ts "./examples/web-app" --language javascript --analyzer JavaScriptAnalyzer --checkerIds taint_flow_js_input,sanitizer --entrypointMode BOTH --ruleConfigFile resource/example-rule-config/rule_config_js_web_security_ext.json --report ./report/js-security-ext

node -r ./node_modules/tsx/dist/cjs/index.cjs src/main.ts "./examples/php-app" --language php --analyzer PhpAnalyzer --checkerIds taint_flow_php_input,sanitizer --entrypointMode BOTH --ruleConfigFile resource/example-rule-config/rule_config_php_framework_security_ext.json --report ./report/php-security-ext
```

`--ruleConfigFile` accepts one JSON file and replaces the selected external rules file; it does not automatically append to a language's example file. To compose packs, concatenate their top-level JSON arrays into a separate application-owned file and pass that file. Keep sanitizer IDs unique. Retain the relevant checker IDs when adding your own entrypoints or sinks.

`--ruleConfigFile` 接受一个 JSON 文件，不会自动追加语言示例规则。若需组合规则包，应把顶层 JSON 数组合并到应用自有文件中，再指定该文件，同时确保 sanitizer ID 唯一。添加自定义入口或 sink 时保留相应的 checker ID。

Java uses `taint_flow_java_input`; the Java pack also supports the registered `taint_flow_java_input_inner` checker for callers that already use it. The PHP checker collects framework entrypoints, including service methods with parameters; a plain PHP file with no recognized entrypoint may not be analyzed. Supply an application entrypoint appropriate for the baseline engine. The tests use actual service entrypoints for PHP and actual project analysis for all languages.

Java 使用 `taint_flow_java_input`，规则包同时兼容已注册的 `taint_flow_java_input_inner`。PHP 检查器会采集框架入口，例如带参数的服务方法；不含可识别入口的普通 PHP 文件可能不会进入分析。应根据当前引擎提供应用入口。测试使用真实 PHP 服务入口，三种语言均走实际项目分析流程。

## Schema and sanitizer behavior / 配置结构与净化器行为

Each file is a JSON array containing one object with `checkerIds`, `sources`, `sinks`, and `sanitizers`. Property/global sources use `sources.TaintSource`; return-value sources use `sources.FuncCallReturnValueTaintSource`. PHP UAST removes the `$` in superglobal paths (`_COOKIE`), and represents a static access such as `Request::input` as `Request.input`.

每个文件都是 JSON 数组，包含一个具有 `checkerIds`、`sources`、`sinks`、`sanitizers` 字段的对象。属性或全局变量源放在 `TaintSource` 中，调用返回值源放在 `FuncCallReturnValueTaintSource` 中。PHP UAST 会移除超全局变量路径中的 `$`，并将 `Request::input` 这样的静态访问表示为 `Request.input`。

Sinks use `sinks.FuncCallTaintSink`. Argument positions are zero-based strings; `"-1"` means the receiver, and `"*"` means all explicit arguments. `URL.openConnection` reads its target from the receiver, **not** argument 0. `move_uploaded_file` checks destination argument 1. File-write rules check the path, not arbitrary file contents. `res.redirect` deliberately models the single-argument overload with `argNum: 1`.

Sink 使用 `FuncCallTaintSink`。参数下标从零开始，以字符串表示；`"-1"` 表示接收对象，`"*"` 表示所有显式参数。`URL.openConnection` 检查 URL 接收对象，`move_uploaded_file` 检查下标为 1 的目标路径，文件写入规则只检查路径。`res.redirect` 通过 `argNum: 1` 精确限定单参数重载。

Sanitizers use the supported flat array schema: explicit `id`, `sanitizerType: "FunctionCallSanitizer"`, and `sanitizerScenario: "SANITIZER.FILTER_BY_FUNCTIONCALL"`. Only sinks listing the ID in `sanitizerIds` recognize that sanitizer. Filtering applies to the returned value; discarding the return does not guard the original input.

净化器采用引擎支持的扁平数组形式，显式声明 ID、`FunctionCallSanitizer` 类型和 `SANITIZER.FILTER_BY_FUNCTIONCALL` 场景。只有在 `sanitizerIds` 中引用该 ID 的 sink 才认可它。净化标记加在返回值上，忽略返回值不会保护原始输入。

**Baseline output contract:** YASA at `eb812a9abfc8faf6fdb41627f3519aa7ce126201` retains guarded flows in raw `taintflow` findings and exposes their `matchedSanitizerTags` (also in SARIF). These packs do not change that engine behavior. The suite proves the exact tag is present and that the following explicitly filtered consumer view contains no unmitigated finding for a correctly guarded fixture:

**基线输出约定：** 当前基线引擎保留带净化器标记的原始 `taintflow` 结果，并在 `matchedSanitizerTags` 中记录匹配信息，SARIF 同样保留该信息。本规则包不改变引擎行为。测试验证精确的净化器 ID，并验证下列明确的消费端过滤视图不再包含相应未净化告警；这不等于原始结果被引擎删除。

```js
const unmitigated = (findings.taintflow ?? []).filter((finding) => (finding.matchedSanitizerTags ?? []).length === 0)
```

Apply such filtering only after reviewing the sanitizer's context and the application's assumptions. The engine's tag is evidence that a configured function matched, not proof of exploitability or of complete validation.

只有在确认净化器上下文及应用约束后，才应采用此类过滤。标记说明配置中的函数已匹配，并不证明漏洞可利用，也不证明验证已经完整。

## Full inventory / 完整规则清单

IDs in the first column identify inventory rows; only `ext.*` sanitizer IDs are JSON identifiers. `S` = source / 污点源, `K` = sink / 汇聚点, `C` = sanitizer / 净化器. Java owner names below correspond to `calleeType`; JavaScript patterns without an owner are syntactic paths and therefore depend on the displayed binding names.

首列编号用于对照清单，只有 `ext.*` 净化器 ID 是 JSON 中的标识符。Java 的 owner 对应 `calleeType`。没有类型限定的 JavaScript 路径按语法匹配，因此需要使用表中展示的绑定名称。

### Java / Spring — 18 rules

File: `resource/example-rule-config/rule_config_java_spring_security_ext.json`

| ID     | Kind / 类型 | Owner and signature / 所属类型及签名                                        | Selection or context / 位置或上下文              |
| ------ | ----------- | --------------------------------------------------------------------------- | ------------------------------------------------ |
| JA-S01 | S           | `org.springframework.http.server.reactive.ServerHttpRequest.getQueryParams` | Return value; query map / 返回查询映射           |
| JA-S02 | S           | `org.springframework.http.HttpHeaders.getFirst`                             | Return value / 返回值                            |
| JA-S03 | S           | `jakarta.servlet.http.Cookie.getValue`                                      | Return value / 返回值                            |
| JA-S04 | S           | `org.springframework.web.multipart.MultipartFile.getOriginalFilename`       | Return value; client filename / 客户端文件名     |
| JA-K01 | K           | `Runtime.exec`                                                              | Argument 0; command execution / 命令执行         |
| JA-K02 | K           | `ProcessBuilder.command`                                                    | Argument 0; command selection / 命令选择         |
| JA-K03 | K           | `javax.script.ScriptEngine.eval`                                            | Argument 0; code / 代码执行                      |
| JA-K04 | K           | `Class.forName`                                                             | Argument 0; class selection / 类选择             |
| JA-K05 | K           | `java.net.URL.openConnection`                                               | Receiver `-1`; SSRF                              |
| JA-K06 | K           | `org.springframework.web.client.RestTemplate.getForObject`                  | Argument 0; SSRF                                 |
| JA-K07 | K           | `java.nio.file.Files.readAllBytes`                                          | Argument 0; path / 路径                          |
| JA-K08 | K           | `java.nio.file.Files.write`                                                 | Argument 0; path / 路径                          |
| JA-K09 | K           | `jakarta.servlet.http.HttpServletResponse.sendRedirect`                     | Argument 0; redirect / 重定向                    |
| JA-K10 | K           | `java.io.PrintWriter.print`                                                 | Argument 0; HTML text; JA-C01/02                 |
| JA-K11 | K           | `java.sql.Statement.executeQuery`                                           | Argument 0; SQL; JA-C03                          |
| JA-C01 | C           | `org.springframework.web.util.HtmlUtils.htmlEscape`                         | `ext.java.html`; HTML text / HTML 文本           |
| JA-C02 | C           | `org.owasp.esapi.Encoder.encodeForHTML`                                     | `ext.java.esapi-html`; HTML text / HTML 文本     |
| JA-C03 | C           | `Integer.parseInt`                                                          | `ext.java.integer`; numeric SQL value / SQL 数值 |

Use declared/import-resolved Java receiver types. For example, `Runtime runtime = Runtime.getRuntime(); runtime.exec(value)` supplies the declared `Runtime` type. A library accessor's return type may require a typed local variable or available library definitions: `Encoder encoder = ESAPI.encoder();`. The ESAPI rule matches `encoder.encodeForHTML(value)` when that receiver type resolves. The pack does not claim to infer every untyped/chained external return or cover the legacy `javax.servlet` namespace.

Java 规则依赖声明类型或导入解析结果，例如使用具有声明类型的 `Runtime runtime`。外部库访问器的返回值可能需要带类型的局部变量或可用的库定义，例如 `Encoder encoder = ESAPI.encoder();`。ESAPI 规则在 `Encoder` 接收对象类型解析成功时匹配编码调用。此规则包不保证推断所有未知库的链式返回类型，也未覆盖旧的 `javax.servlet` 命名空间。

### JavaScript web — 19 rules

File: `resource/example-rule-config/rule_config_js_web_security_ext.json`

| ID     | Kind / 类型 | Pattern / 匹配模式    | Selection or context / 位置或上下文                                                            |
| ------ | ----------- | --------------------- | ---------------------------------------------------------------------------------------------- |
| JS-S01 | S           | `request.query`       | Fastify/Express query fields / 查询参数                                                        |
| JS-S02 | S           | `request.params`      | Route parameters / 路由参数                                                                    |
| JS-S03 | S           | `request.body`        | Request body / 请求体                                                                          |
| JS-S04 | S           | `ctx.request.body`    | Koa body / Koa 请求体                                                                          |
| JS-S05 | S           | `searchParams.get`    | `URLSearchParams` instance under the `searchParams` binding; return value / 约定绑定名的返回值 |
| JS-K01 | K           | `vm.runInNewContext`  | Argument 0; code / 代码执行                                                                    |
| JS-K02 | K           | `vm.runInThisContext` | Argument 0; code / 代码执行                                                                    |
| JS-K03 | K           | `Function`            | All arguments; dynamic function code / 动态函数代码                                            |
| JS-K04 | K           | `eval`                | Argument 0; code / 代码执行                                                                    |
| JS-K05 | K           | `res.redirect`        | Argument 0, one-argument overload; JS-C03                                                      |
| JS-K06 | K           | `res.send`            | Argument 0; HTML; JS-C01/02                                                                    |
| JS-K07 | K           | `document.write`      | All arguments; HTML; JS-C01/02                                                                 |
| JS-K08 | K           | `sequelize.query`     | Argument 0; raw SQL / 原始 SQL                                                                 |
| JS-K09 | K           | `knex.raw`            | Argument 0; raw SQL / 原始 SQL                                                                 |
| JS-K10 | K           | `fs.readFileSync`     | Argument 0; path; JS-C04                                                                       |
| JS-C01 | C           | `DOMPurify.sanitize`  | `ext.js.dompurify`; HTML                                                                       |
| JS-C02 | C           | `validator.escape`    | `ext.js.html`; HTML text / HTML 文本                                                           |
| JS-C03 | C           | `encodeURIComponent`  | `ext.js.uri-component`; redirect path component / 重定向路径组件                               |
| JS-C04 | C           | `path.basename`       | `ext.js.basename`; leaf filename / 文件名组件                                                  |

Use the listed JavaScript bindings, or adapt a copy of the config to your aliases. `innerHTML` assignments and the two-argument redirect overload are outside this pack. `Function` covers both call and constructor syntax via the registered analyzer hooks. This is a taint-flow pack; algorithm names or JWT options are not treated as tainted-data vulnerabilities merely because a cryptography API is called.

JavaScript 需要使用清单中的绑定名称，或在应用自己的配置副本中适配别名。本包不覆盖 `innerHTML` 赋值及双参数 `redirect` 重载；`Function` 的普通调用和构造调用由分析器现有钩子处理。本包侧重污点流，不会仅因调用密码学 API 就把算法名称或 JWT 参数视为污点漏洞。

### PHP frameworks — 20 rules

File: `resource/example-rule-config/rule_config_php_framework_security_ext.json`

| ID     | Kind / 类型 | Pattern / 匹配模式                 | Selection or context / 位置或上下文                                       |
| ------ | ----------- | ---------------------------------- | ------------------------------------------------------------------------- |
| PH-S01 | S           | `$_COOKIE` → `_COOKIE`             | Cookie fields / Cookie 字段                                               |
| PH-S02 | S           | `$_FILES` → `_FILES`               | Upload metadata / 上传元数据                                              |
| PH-S03 | S           | `$_SERVER` → `_SERVER`             | Request-derived server fields / 请求相关服务端字段                        |
| PH-S04 | S           | `Request::input` → `Request.input` | Laravel facade return / Laravel facade 返回值                             |
| PH-S05 | S           | `Request::query` → `Request.query` | Laravel facade return / Laravel facade 返回值                             |
| PH-K01 | K           | `eval`                             | Argument 0; code / 代码执行                                               |
| PH-K02 | K           | `preg_replace`                     | Argument 0; dynamic regex pattern / 动态正则模式                          |
| PH-K03 | K           | `unserialize`                      | Argument 0; deserialization / 反序列化                                    |
| PH-K04 | K           | `header`                           | Argument 0; header injection / 响应头注入                                 |
| PH-K05 | K           | `move_uploaded_file`               | Argument 1; destination path; PH-C04                                      |
| PH-K06 | K           | `file_put_contents`                | Argument 0; path; PH-C04                                                  |
| PH-K07 | K           | `unlink`                           | Argument 0; path; PH-C04                                                  |
| PH-K08 | K           | `simplexml_load_string`            | Argument 0; XML; parser settings affect XXE risk / XXE 风险取决于解析设置 |
| PH-K09 | K           | `printf`                           | Argument 0; HTML output; PH-C01                                           |
| PH-K10 | K           | `system`                           | Argument 0; shell command; PH-C03                                         |
| PH-K11 | K           | `mysqli_query`                     | Argument 1; SQL; PH-C02                                                   |
| PH-C01 | C           | `htmlspecialchars`                 | `ext.php.html`; HTML text / HTML 文本                                     |
| PH-C02 | C           | `intval`                           | `ext.php.integer`; numeric SQL value / SQL 数值                           |
| PH-C03 | C           | `escapeshellarg`                   | `ext.php.shell-arg`; one shell argument / 单个 shell 参数                 |
| PH-C04 | C           | `basename`                         | `ext.php.basename`; leaf filename / 文件名组件                            |

PHP's production checker also collects built-in request sources in `BOTH` mode. The test suite therefore uses literal controls for PHP source rules rather than claiming that deleting a config source disables the engine's own source collection. `preg_replace` is a regex-pattern sink here; the rule does not claim that modern PHP still supports the removed `/e` evaluation modifier. A tainted XML finding is a review signal, not a claim that every libxml configuration permits external entities.

PHP 生产检查器在 `BOTH` 模式下还会自采集请求源，因此测试对 PHP 源使用常量阴性对照，不声称删除配置源就能禁用内置源采集。这里的 `preg_replace` 检查动态正则模式，不假定现代 PHP 仍支持已移除的 `/e` 执行修饰符。XML 污点结果表示需要复核，不代表所有 libxml 配置都允许外部实体。

## Sanitizer assumptions / 净化器适用条件

- HTML encoders apply to HTML text, not JavaScript, CSS, URL authorization, or SQL. Use safe HTML quoting and appropriate `htmlspecialchars` flags/encoding; the PHP fixture supplies `ENT_QUOTES | ENT_SUBSTITUTE` and UTF-8. Treat DOMPurify configuration as part of application review.
- Numeric conversion is modeled only for a numeric SQL value appended to a fixed query prefix. Parameterized SQL remains preferable; these conversions do not validate identifiers or authorization.
- `encodeURIComponent` applies to a component after a trusted relative redirect prefix such as `/items/`. It does not authorize arbitrary external URLs or sanitize server-side request destinations.
- `basename` requires a trusted fixed directory, a permitted filename/suffix, and separate symlink/containment checks. The fixtures append `.txt` beneath a fixed uploads directory. It does not validate upload contents, permissions, or ownership.
- `escapeshellarg` applies to one argument after a fixed command. It does not approve an attacker-selected executable or eliminate option injection; use an argument separator/allowlist where appropriate.

- HTML 编码仅适用于 HTML 文本，不适用于 JavaScript、CSS、URL 授权或 SQL。PHP 测试显式指定引号标志及 UTF-8；DOMPurify 的配置仍需应用侧复核。
- 数值转换只用于固定 SQL 前缀后的数值位置，不能验证标识符或权限；优先采用参数化查询。
- URL 组件编码应放在 `/items/` 等可信相对重定向前缀之后，不能替代外部 URL 授权或 SSRF 防护。
- `basename` 需要固定可信目录、允许的文件名及后缀，并独立检查符号链接及目录包含关系；不能验证文件内容或权限。
- shell 参数转义仅适用于固定命令后的单个参数，不能授权可执行文件，也不能解决全部选项注入问题。

## Verification / 验证

The suite in `test/rules-basic-handler/test-extended-framework-ruleconfigs.ts` invokes the real Java, JavaScript, and PHP project analyzers, parses source fixtures, loads every rule, and inspects real source/sink traces. It includes unsafe flows, literal controls, sink-removal controls, source-removal controls where engine collection is independent, exact sanitizer-tag checks, sanitizer-removal controls, unused-return checks, and unlinked-sink checks. It also runs each unchanged production file with automatic entrypoint collection. There are no analyzer mocks or executable attack payloads; fixture programs are analyzed, never run.

测试套件调用三种语言的真实项目分析器，解析源码、加载全部规则，并检查实际 source/sink trace；覆盖不安全数据流、常量对照、删除 sink、适用情况下删除 source、精确净化器标记、删除净化器、忽略净化返回值及无关联 sink 等场景，也直接加载原始生产配置并使用自动入口采集。测试不模拟分析器，不执行被分析的示例代码。

```sh
node ./node_modules/typescript/bin/tsc --noEmit
node ./node_modules/typescript/bin/tsc -p tsconfig.change-impact.json
node ./node_modules/prettier/bin/prettier.cjs --check resource/example-rule-config/rule_config_java_spring_security_ext.json resource/example-rule-config/rule_config_js_web_security_ext.json resource/example-rule-config/rule_config_php_framework_security_ext.json test/rules-basic-handler/test-extended-framework-ruleconfigs.ts docs/guide/extended-security-ruleconfigs.md
node -r ./node_modules/tsx/dist/cjs/index.cjs -e "const Mocha = require('mocha'); const mocha = new Mocha({timeout:60000}); mocha.addFile('test/rules-basic-handler/test-extended-framework-ruleconfigs.ts'); mocha.run(failures => { process.exitCode = failures ? 1 : 0; });"
```

Run the suite serially: engine configuration and rule caches are process-global. It uses unique directories under `report/` and restores configuration and sanitizer caches afterward. Remove temporary dependency junctions and `report/` before staging a patch.

应串行运行：引擎配置及规则缓存属于进程全局状态。测试在 `report/` 中使用独立目录，结束后恢复配置和净化器缓存。提交补丁前删除临时依赖 junction 和 `report/`。
