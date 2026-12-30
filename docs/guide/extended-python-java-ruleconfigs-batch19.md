# Extended Python and Java RuleConfig packs, batch 19

Batch 19 adds 60 opt-in rules to the existing `taint_flow_python_input` and
`taint_flow_java_input` checkers: six return-value sources, 18 call sinks and six
contextual return-value sanitizers per language. These packs run on unmodified
base `eb812a9abfc8faf6fdb41627f3519aa7ce126201`; only four files are added.

本批次为 Python 和 Java 各增加 30 条可选规则，共 60 条。每包包含 6 条 source、
18 条 sink 和 6 条上下文相关 sanitizer。Java 使用基线原生支持的扁平
`sanitizers` 数组；Python 使用 `FunctionCallSanitizer` 分组。无需 PR74，
也不修改引擎、检查器注册表、共享配置或历史清单。

## Load and scope / 加载与适用范围

Use `resource/example-rule-config/rule_config_python_extended_ext19.json` or
`resource/example-rule-config/rule_config_java_extended_ext19.json` with
`--ruleConfigFile`. Select the corresponding `PythonAnalyzer` or `JavaAnalyzer`,
`loadDefaultRule: false`, `loadExternalRule: true`, `checkerPackIds: []`, and
`checkerIds: ["taint_flow_python_input", "sanitizer"]` or
`["taint_flow_java_input", "sanitizer"]`. Enable the sanitizer checker to record
tags. Use normal application entrypoint collection, or add custom entrypoints to
a temporary pack copy for `--entrypointMode ONLY_CUSTOM`.

```powershell
node --require tsx/cjs src/main.ts --configFilePath <java-cli.json> `
  --ruleConfigFile resource/example-rule-config/rule_config_java_extended_ext19.json `
  --report <java-report> --workerCount 1 <java-project>
```

```bash
node --require tsx/cjs src/main.ts --configFilePath <python-cli.json> \
  --ruleConfigFile resource/example-rule-config/rule_config_python_extended_ext19.json \
  --uastSDKPath "$YASA_UAST4PY" --report <python-report> --workerCount 1 <python-project>
```

`args` are zero-based explicit arguments, excluding the receiver. Sources use
`scopeFile: "all"` and `scopeFunc: "all"`. Python signatures match lexical names;
`request`, `pg`, `sa_connection`, `directory` and `js_context` are application
variables. Adapt their qualifiers to project conventions. `os.environ.get` is
an explicitly selected external configuration boundary, not a claim that every
deployment environment is attacker-controlled. Java also requires the exact
declared receiver type below. Name-based overload matching makes sinks
conservative review boundaries; a finding alone does not prove a vulnerability.

Python 按词法限定名匹配；Java 还要求指定接收者类型。环境变量 source 应按实际
信任边界选择。SQL 参数绑定、文件路径约束、网络目标授权和周围语法仍由应用
保证。测试程序仅被解析和分析，从不执行 SQL、文件、LDAP、网络或脚本操作。

## Rule inventory / 规则清单

### Python sources (6)

| Signature               | Receiver       | Boundary                                                |
| ----------------------- | -------------- | ------------------------------------------------------- |
| `request.values.get`    | `Lexical call` | Flask combined query/form value                         |
| `request.environ.get`   | `Lexical call` | WSGI external request environment field                 |
| `request.view_args.get` | `Lexical call` | Flask route variable                                    |
| `request.get_json`      | `Lexical call` | Flask parsed external JSON body                         |
| `os.environ.get`        | `Lexical call` | Explicitly opt-in external process environment boundary |
| `sys.stdin.readlines`   | `Lexical call` | External standard input lines                           |

### Python sinks (18)

| Signature                       | Receiver       | args  | Attribute and context                                                                                    |
| ------------------------------- | -------------- | ----- | -------------------------------------------------------------------------------------------------------- |
| `pg.fetchval`                   | `Lexical call` | `0`   | `PythonSQLText`: asyncpg SQL statement text                                                              |
| `pandas.read_sql_table`         | `Lexical call` | `0`   | `PythonSQLIdentifier`: Caller-selected SQL table identifier                                              |
| `sa_connection.exec_driver_sql` | `Lexical call` | `0`   | `PythonSQLText`: SQLAlchemy connection variable raw driver SQL                                           |
| `os.scandir`                    | `Lexical call` | `0`   | `PythonDirectoryPath`: Directory enumeration path                                                        |
| `os.listdir`                    | `Lexical call` | `0`   | `PythonDirectoryPath`: Directory listing path                                                            |
| `os.chown`                      | `Lexical call` | `0`   | `PythonFilesystemPath`: Ownership change target                                                          |
| `os.lstat`                      | `Lexical call` | `0`   | `PythonFilesystemPath`: Symlink-aware metadata path                                                      |
| `os.readlink`                   | `Lexical call` | `0`   | `PythonFilesystemPath`: Symlink target disclosure path                                                   |
| `os.replace`                    | `Lexical call` | `0,1` | `PythonFilesystemPath`: Replacement source and destination paths                                         |
| `os.renames`                    | `Lexical call` | `0,1` | `PythonFilesystemPath`: Recursive rename source and destination paths                                    |
| `shutil.disk_usage`             | `Lexical call` | `0`   | `PythonFilesystemPath`: Filesystem usage probe path                                                      |
| `shutil.copymode`               | `Lexical call` | `0,1` | `PythonFilesystemPath`: Permission-copy source and destination paths                                     |
| `requests.options`              | `Lexical call` | `0`   | `PythonHTTPURL`: HTTP URL; query-value encoding only after trusted origin and separators                 |
| `httpx.head`                    | `Lexical call` | `0`   | `PythonHTTPURL`: HTTP HEAD URL                                                                           |
| `js_context.eval`               | `Lexical call` | `0`   | `PythonJavaScriptLiteral`: QuickJS context variable; complete JSON literal in standalone JavaScript only |
| `directory.search_ext`          | `Lexical call` | `2`   | `PythonLDAPFilter`: python-ldap connection variable; one filter assertion value                          |
| `directory.add_s`               | `Lexical call` | `0`   | `PythonLDAPDN`: python-ldap connection variable; one RDN attribute value                                 |
| `os.startfile`                  | `Lexical call` | `0`   | `PythonExecutableSelection`: Windows shell-open target selected by input                                 |

### Python sanitizers (6)

| Signature / receiver                                | ID                           | Referencing sink       | Limited context                                                                                        |
| --------------------------------------------------- | ---------------------------- | ---------------------- | ------------------------------------------------------------------------------------------------------ |
| `urllib.parse.quote_from_bytes` / `Lexical call`    | `ext19.py.query-bytes`       | `requests.options`     | One UTF-8 byte query value after a trusted origin; default slash preservation does not authorize a URL |
| `tornado.escape.url_escape` / `Lexical call`        | `ext19.py.query-value`       | `requests.options`     | One query/form value after a trusted origin; not URL authorization                                     |
| `tornado.escape.json_encode` / `Lexical call`       | `ext19.py.tornado-json`      | `js_context.eval`      | Complete JSON string literal in standalone JavaScript; no enclosing quotes                             |
| `jinja2.utils.htmlsafe_json_dumps` / `Lexical call` | `ext19.py.jinja-json`        | `js_context.eval`      | Complete JSON string literal in standalone JavaScript; no enclosing quotes                             |
| `ldap.filter.escape_filter_chars` / `Lexical call`  | `ext19.py.ldap-filter-value` | `directory.search_ext` | One LDAP filter assertion value inside trusted filter syntax                                           |
| `ldap.dn.escape_dn_chars` / `Lexical call`          | `ext19.py.ldap-rdn-value`    | `directory.add_s`      | One LDAP RDN attribute value; requires current python-ldap RFC4514 handling; not DN authorization      |

### Java sources (6)

| Signature       | Receiver                  | Boundary                                  |
| --------------- | ------------------------- | ----------------------------------------- |
| `queryString`   | `io.javalin.http.Context` | Javalin raw query string                  |
| `bodyAsClass`   | `io.javalin.http.Context` | Javalin external body converted to String |
| `formParamMap`  | `io.javalin.http.Context` | Javalin form values map                   |
| `queryParamMap` | `io.javalin.http.Context` | Javalin query values map                  |
| `pathParamMap`  | `io.javalin.http.Context` | Javalin route variables map               |
| `headerMap`     | `io.javalin.http.Context` | Javalin request headers map               |

### Java sinks (18)

| Signature             | Receiver                                      | args  | Attribute and context                                                                         |
| --------------------- | --------------------------------------------- | ----- | --------------------------------------------------------------------------------------------- |
| `readFileToString`    | `org.apache.commons.io.FileUtils`             | `0`   | `JavaFilesystemPath`: Text read path only                                                     |
| `readFileToByteArray` | `org.apache.commons.io.FileUtils`             | `0`   | `JavaFilesystemPath`: Binary read path                                                        |
| `readLines`           | `org.apache.commons.io.FileUtils`             | `0`   | `JavaFilesystemPath`: Line read path                                                          |
| `openInputStream`     | `org.apache.commons.io.FileUtils`             | `0`   | `JavaFilesystemPath`: Input stream path                                                       |
| `openOutputStream`    | `org.apache.commons.io.FileUtils`             | `0`   | `JavaFilesystemPath`: Output stream path                                                      |
| `deleteDirectory`     | `org.apache.commons.io.FileUtils`             | `0`   | `JavaFilesystemPath`: Recursive deletion path                                                 |
| `cleanDirectory`      | `org.apache.commons.io.FileUtils`             | `0`   | `JavaFilesystemPath`: Directory cleanup target                                                |
| `deleteQuietly`       | `org.apache.commons.io.FileUtils`             | `0`   | `JavaFilesystemPath`: Deletion path with suppressed exceptions                                |
| `forceMkdirParent`    | `org.apache.commons.io.FileUtils`             | `0`   | `JavaFilesystemPath`: Create parent of target path                                            |
| `moveDirectory`       | `org.apache.commons.io.FileUtils`             | `0,1` | `JavaFilesystemPath`: Move source and destination directories                                 |
| `copyFileToDirectory` | `org.apache.commons.io.FileUtils`             | `0,1` | `JavaFilesystemPath`: Copy source and destination paths                                       |
| `fetchSingle`         | `org.jooq.DSLContext`                         | `0`   | `JavaSQLText`: jOOQ raw SQL query                                                             |
| `fetchOptional`       | `org.jooq.DSLContext`                         | `0`   | `JavaSQLText`: jOOQ optional-result raw SQL text                                              |
| `queryForMap`         | `org.springframework.jdbc.core.JdbcTemplate`  | `0`   | `JavaSQLText`: Spring JDBC SQL text                                                           |
| `executeObjectScript` | `com.eclipsesource.v8.V8`                     | `0`   | `JavaJSONString`: JSON string content in a trusted object literal in standalone JavaScript    |
| `executeStringScript` | `com.eclipsesource.v8.V8`                     | `0`   | `JavaJavaScriptString`: Quoted string content in standalone JavaScript; not HTML or templates |
| `patchForObject`      | `org.springframework.web.client.RestTemplate` | `0`   | `JavaHTTPURL`: HTTP URL; tag only for a fixed-origin query value                              |
| `setProperty`         | `org.w3c.dom.css.CSSStyleDeclaration`         | `1`   | `JavaCSSString`: One quoted CSS string in trusted property; no URL or full declaration        |

### Java sanitizers (6)

| Signature / receiver                                       | ID                                  | Referencing sink      | Limited context                                                                       |
| ---------------------------------------------------------- | ----------------------------------- | --------------------- | ------------------------------------------------------------------------------------- |
| `escapeJson` / `org.apache.commons.text.StringEscapeUtils` | `ext19.java.commons-json-content`   | `executeObjectScript` | JSON string content between trusted double quotes; not a complete literal             |
| `escapeJsonMinimal` / `org.unbescape.json.JsonEscape`      | `ext19.java.unbescape-json-content` | `executeObjectScript` | JSON string content between trusted double quotes; not a complete literal             |
| `forJavaScriptSource` / `org.owasp.encoder.Encode`         | `ext19.java.js-source-content`      | `executeStringScript` | Single/double quoted standalone JavaScript string content only                        |
| `forCssString` / `org.owasp.encoder.Encode`                | `ext19.java.css-string-content`     | `setProperty`         | One quoted CSS string in trusted property; not CSS URLs or arbitrary declarations     |
| `forUriComponent` / `org.owasp.encoder.Encode`             | `ext19.java.uri-query-value`        | `patchForObject`      | One query value after trusted scheme, origin and separators; not SSRF prevention      |
| `encodeForURL` / `org.owasp.esapi.Encoder`                 | `ext19.java.esapi-query-value`      | `patchForObject`      | One form/query value after trusted scheme, origin and separators; not SSRF prevention |

## Contextual sanitizer tags / 上下文标签

All sanitizers use `sanitizerType: "FunctionCallSanitizer"`,
`sanitizerScenario: "SANITIZER.FILTER_BY_FUNCTIONCALL"`, `argNum: 1`, and
`args: ["0"]`. Only the return value receives the tag; discarding it does not
sanitize the original variable. Each ID is referenced by exactly one local sink.
Extra-argument overloads are deliberately excluded. The engine does not prove
the surrounding context or dependency version.

The baseline retains tagged SARIF findings. Removing sanitizers must remove tags
while preserving finding counts; removing sources must reduce findings to zero.
A matching tag is review evidence, not suppression or a general security
guarantee. Wrong-context, discarded-return and wrong-receiver uses remain untagged.

净化器只对返回值打标；丢弃返回值不净化原变量。标签只与指定的本地 sink 关联。
基线保留带标签的发现：删除 sanitizer 后标签消失而发现数不变，删除 source
后发现归零。标签不能代替周围引号、可信前缀、访问控制或依赖版本检查。

Python JSON serializers produce complete literals, including quotes, for
standalone JavaScript. Java JSON encoders produce string content requiring
trusted surrounding double quotes. Java JavaScript and CSS encoders cover only
quoted string content in the respective standalone language contexts. These tags
do not cover HTML nesting, arbitrary expressions, CSS URLs or template literals.
The URL encoders cover one query value after a fixed origin and trusted
separators, not a complete URL or SSRF prevention. `quote_from_bytes` requires
bytes (the fixture uses UTF-8 encoding); its default slash preservation does not
change query-value delimiters. LDAP filter escaping covers one assertion value;
DN escaping covers one RDN attribute value. Neither grants LDAP authorization.
Use current python-ldap RFC4514 handling for NUL and edge spaces, and do not
decode escaped values before composing their intended syntax.

中文说明：JSON 完整字面量与字符串内容不能混用；URL 编码只限固定目标中的一个
查询值，不防 SSRF；LDAP 过滤器值和 DN 属性值编码不能互换。文件路径约束与
目标授权始终需要独立检查，规则本身不会验证以上先决条件。

API references:
[Tornado encoders](https://www.tornadoweb.org/en/stable/escape.html),
[Python URL quoting](https://docs.python.org/3/library/urllib.parse.html#url-quoting),
[Jinja JSON implementation](https://github.com/pallets/jinja/blob/main/src/jinja2/utils.py),
[python-ldap filter handling](https://www.python-ldap.org/en/latest/reference/ldap-filter.html),
[python-ldap DN implementation](https://github.com/python-ldap/python-ldap/blob/main/Lib/ldap/dn.py),
[OWASP encoding contexts](https://owasp.org/projects/java-encoder?tab=how-to-use),
[Unbescape JSON API](https://www.unbescape.org/apidocs/unbescape/1.1.0.RELEASE/org/unbescape/json/JsonEscape.html),
[Commons Text escaping](https://commons.apache.org/proper/commons-text/apidocs/org/apache/commons/text/StringEscapeUtils.html),
[Javalin request methods](https://javalin.io/documentation), and
[jOOQ SQL overloads](https://www.jooq.org/javadoc/latest/org.jooq/org/jooq/DSLContext.html).

## Historical deduplication / 历史去重

The test dynamically reads every tracked JSON in `../../worktrees/baseline`,
every added/modified/renamed JSON version in every commit from
`../../pr-deliverables/GIT_MANIFEST.json`, and all tracked plus nonignored
untracked JSONs in adjacent `../pr81` when present. `git diff-tree -M` enumerates
commit paths and `git show` reads their contents. No PR whitelist or manifest
`files` list limits coverage. Linux Git resolves Windows worktree pointers
read-only without changing repository configuration.

The captured baseline has 554 JSONs and 1,417 rule records. All 79 commits add
160 JSON versions and 2,440 records. Observed PR81 was at the base: 554 JSONs and
1,417 records. Total: 1,268 JSON versions, 134 rule-bearing versions, 5,274 records
and 4,328 distinct projections. Baseline and sibling each contain the known
empty optional blacklist JSON, counted and explicitly recognized. Unexpected
malformed JSON fails. Future available PR81 additions are audited live.

Independent identities are `(kind, fsig)`, `(calleeType, fsig)`, `('source', path)`
and sanitizer `id`; missing and empty receivers normalize identically. Changing
language, receiver, arguments, checker or scope cannot hide a collision. These
60 new records have 132 projections, zero internal duplicates and zero historical
intersections. Historical duplicates are not new rules.

The embedded lossless gzip snapshot carries every projection and per-reference
document receipts. SHA-256 verifies its decompressed bytes before use. Only an
absent external manifest permits fallback. A present but incomplete manifest,
missing commit or changed historical rule document fails. Set
`YASA_REQUIRE_ALL_REFERENCES=1` to require live history. Portable results describe
the captured state; they cannot audit future unavailable sibling changes.
Overrides: `YASA_PR80_MANIFEST`, `YASA_PR80_REPOSITORY`, `YASA_BASELINE_ROOT`,
`YASA_PR81_ROOT`.

动态去重覆盖全部 PR1–PR79、完整基线和可用 PR81；四种投影独立检查，不用语言
或接收者变更掩盖重复。清单缺失时才使用经 SHA-256 校验的完整快照；清单存在
但历史缺失时直接失败。其他工作树、历史清单和基线均只读。

## Reproduce verification / 复现验证

Install dependencies normally. Select `java`, `python` or `schema`; leaving the
selector unset runs both real analyzers and requires both parser environments.

```powershell
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
$env:YASA_EXT19_LANGUAGE = 'java'
$env:YASA_REQUIRE_ALL_REFERENCES = '1'
node --require tsx/cjs -e "const Mocha=require('mocha'); const m=new Mocha({timeout:900000,reporter:'json'}); m.addFile('test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch19.ts'); m.run(n=>{process.exitCode=n?1:0});"
```

The suite exports `logs/pr80-validation-artifacts/run-linux.sh`. Its default
runtime archive is the existing PR61 `linux-runtime.tar.gz`; override it through
`YASA_LINUX_RUNTIME_ARCHIVE`. The archive must contain Linux `node_modules`,
`tools/node`, `tools/esbuild` and real `tools/uast4py`. To copy an existing Linux
`deps/uast4py/uast4py` instead, set `YASA_LINUX_UAST4PY`. No archive, dependency
directory or source file in another worktree is changed.

Package exact checkout inputs before invoking WSL:

```powershell
@'
import hashlib,json,pathlib,tarfile
root=pathlib.Path.cwd(); out=root/'logs/pr80-validation-artifacts'; hashes={}
with tarfile.open(out/'linux-inputs.tar.gz','w:gz') as archive:
    for name in ['src','resource','package.json','tsconfig.json',
                 'test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch19.ts']:
        target=root/name; archive.add(target,arcname=name)
        for f in target.rglob('*') if target.is_dir() else [target]:
            if f.is_file(): hashes[f.relative_to(root).as_posix()]=hashlib.sha256(f.read_bytes()).hexdigest()
(out/'linux-input-sha256.json').write_text(json.dumps(hashes,indent=2),encoding='utf-8')
'@ | python -
$windowsPath = (Get-Location).Path.Replace('\', '/')
$checkoutWsl = (wsl.exe -d Ubuntu-24.04 -- wslpath -u $windowsPath).Trim()
wsl.exe -d Ubuntu-24.04 -u root -- bash "$checkoutWsl/logs/pr80-validation-artifacts/run-linux.sh"
wsl.exe -d Ubuntu-24.04 -u root -- mountpoint -q "$checkoutWsl/logs/pr80-validation-artifacts/linux-runtime"
# mountpoint must return a non-mount status, never 0.
```

The harness mounts private tmpfs, extracts the PR61 Linux runtime, verifies all
input hashes against both checkout and extracted files, and applies `chmod +x`
to Linux tools. It exports `NODE_PATH="$track/YASA-Engine/node_modules"`; local
Linux runtime modules resolve first. `trap cleanup EXIT` archives reports and
unmounts even on failure; failed unmounting returns failure. No parser or analyzer
is mocked.

Each language has 75 fixtures covering every source, sink and sanitizer, constants,
reassignment, clean sanitizer inputs, discarded returns, wrong context/qualifier/
receiver, excluded arities, unselected arguments and secondary path arguments.
Three fresh CLI processes scan the production pack, source-free variant and
sanitizer-free variant. Assertions verify exact counts, entrypoints, completed
diagnostics, SARIF 2.1.0, sink locations/attributes, trace snippets and tag IDs.
Empty findings require an explicit zero diagnostic count; the baseline emits no
empty SARIF file. To exercise snapshot fallback, set `YASA_EXT19_LANGUAGE=schema`,
point `YASA_PR80_MANIFEST` at a nonexistent path and unset
`YASA_REQUIRE_ALL_REFERENCES`.

```powershell
npx.cmd prettier --check resource/example-rule-config/rule_config_python_extended_ext19.json resource/example-rule-config/rule_config_java_extended_ext19.json test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch19.ts docs/guide/extended-python-java-ruleconfigs-batch19.md
git diff --check
git diff --cached --check
```

Windows 使用真实 Java 解析器，WSL 使用 tmpfs 中的真实 uast4py。每种语言分别
执行原规则、移除 source、移除 sanitizer 三次 CLI，验证精确发现数量、标签与
SARIF 路径。日志、运行时和报告均不进入补丁。提交前移除临时依赖目录联接
（只删除联接本身），确认仅四个新增文件，并在未修改基线上执行
`git apply --check --index`。
