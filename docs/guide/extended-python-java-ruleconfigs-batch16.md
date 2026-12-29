# Extended Python and Java RuleConfig packs, batch 16

Batch 16 adds 60 opt-in rules to the existing `taint_flow_python_input` and
`taint_flow_java_input` checkers: six return-value sources, 18 call sinks and six
contextual return-value sanitizers per language. The packs run on unmodified base
`eb812a9abfc8faf6fdb41627f3519aa7ce126201`; only four new files are needed.

本批次为现有 Python 与 Java 污点检查器各增加 30 条可选规则，共 60 条。每包包含
6 条返回值 source、18 条函数调用 sink 和 6 条上下文相关的返回值 sanitizer。
Java 使用基线分析器原生支持的扁平 sanitizer 数组；Python 使用
`FunctionCallSanitizer` 分组。无需 PR74 或任何引擎、注册表、清单修改。

## Load a pack

Python: `resource/example-rule-config/rule_config_python_extended_ext16.json`.
Java: `resource/example-rule-config/rule_config_java_extended_ext16.json`.

Use a CLI configuration with `loadDefaultRule: false`, `loadExternalRule: true`,
the appropriate analyzer, and `checkerIds: ["taint_flow_java_input", "sanitizer"]`
or `["taint_flow_python_input", "sanitizer"]`. Keep `checkerPackIds: []` when
isolating these packs. Add custom entrypoints to a temporary copy of the pack
when using `--entrypointMode ONLY_CUSTOM`; otherwise use the application's normal
entrypoint collection. Do not add test entrypoints to the delivered pack.

```powershell
node --require tsx/cjs src/main.ts --configFilePath <java-cli.json> `
  --ruleConfigFile resource/example-rule-config/rule_config_java_extended_ext16.json `
  --report <java-report-directory> --workerCount 1 <java-project>
```

```bash
node --require tsx/cjs src/main.ts --configFilePath <python-cli.json> \
  --ruleConfigFile resource/example-rule-config/rule_config_python_extended_ext16.json \
  --uastSDKPath "$YASA_UAST4PY" --report <python-report-directory> \
  --workerCount 1 <python-project>
```

Use Linux Node and the real Linux `uast4py` for the Python CLI, including when
working from Windows through WSL. A Java scan uses the production Java parser.
The regression fixtures are parsed and analyzed; their programs are never run.
Library imports therefore do not execute SQL, filesystem or network operations.

## Rule inventory

`args` are zero-based explicit arguments and exclude the receiver. Sources have
`scopeFile: "all"` and `scopeFunc: "all"`. Python signatures match lexical call
expressions; `request`, `event`, `pg` and `pool` refer to application variables.
Rename or extend these lexical signatures for a project's naming conventions.
Java rules also require the exact declared receiver type shown below; method
overloads sharing a name are conservative review boundaries, not proof of a flaw.

Python 的调用签名依赖代码中的限定名和变量名；Java 同时限定接收者类型。
Source 表示应用明确选择的外部信任边界，sink 表示需要复核的参数位置，发现结果
并不自动证明可利用漏洞。SQL 应使用绑定参数，文件路径和网络目标仍需独立授权。

### Python sources (6)

| Signature                     | Receiver     | External boundary                                      |
| ----------------------------- | ------------ | ------------------------------------------------------ |
| `request.get_full_path`       | Lexical call | Django request path and query                          |
| `request.get_host`            | Lexical call | Django request host; review allowed-host configuration |
| `request.get_query_arguments` | Lexical call | Tornado multi-value query input                        |
| `request.get_param_as_list`   | Lexical call | Falcon multi-value query input                         |
| `event.get_json`              | Lexical call | Azure Event Grid event payload                         |
| `sys.stdin.readline`          | Lexical call | External standard input line                           |

### Python sinks (18)

| Signature                    | Receiver     | args  | Attribute / selected boundary                                                                |
| ---------------------------- | ------------ | ----- | -------------------------------------------------------------------------------------------- |
| `pandas.read_sql`            | Lexical call | `0`   | `PythonSQLText`: SQL statement text                                                          |
| `duckdb.execute`             | Lexical call | `0`   | `PythonSQLText`: DuckDB SQL statement text                                                   |
| `duckdb.query`               | Lexical call | `0`   | `PythonSQLText`: DuckDB SQL query text                                                       |
| `pg.execute`                 | Lexical call | `0`   | `PythonSQLText`: asyncpg connection SQL statement text                                       |
| `os.mkdir`                   | Lexical call | `0`   | `PythonDirectoryPath`: Directory creation path; sanitizer context is one leaf component      |
| `os.makedirs`                | Lexical call | `0`   | `PythonDirectoryPath`: Recursive directory creation path                                     |
| `os.link`                    | Lexical call | `0,1` | `PythonLinkPath`: Hard link source and destination paths                                     |
| `os.symlink`                 | Lexical call | `0,1` | `PythonLinkPath`: Symbolic link target and destination paths                                 |
| `os.truncate`                | Lexical call | `0`   | `PythonFilesystemPath`: File truncation path                                                 |
| `shutil.make_archive`        | Lexical call | `0`   | `PythonArchiveOutputPath`: Archive output base name only                                     |
| `zipfile.ZipFile`            | Lexical call | `0`   | `PythonArchivePath`: Archive filename                                                        |
| `httpx.stream`               | Lexical call | `1`   | `PythonHTTPURL`: HTTP URL; sanitizer tags apply only to a fixed-origin query component       |
| `requests.put`               | Lexical call | `0`   | `PythonHTTPURL`: HTTP request URL                                                            |
| `pool.request`               | Lexical call | `1`   | `PythonHTTPURL`: urllib3 pool instance request URL                                           |
| `os.spawnvpe`                | Lexical call | `1`   | `PythonExecutableSelection`: PATH executable selection                                       |
| `mako.lookup.TemplateLookup` | Lexical call | `0`   | `PythonTemplateSearchPath`: Template search directory                                        |
| `dukpy.evaljs`               | Lexical call | `0`   | `PythonJavaScriptLiteral`: Complete JSON string literal in standalone JavaScript; never HTML |
| `os.chmod`                   | Lexical call | `0`   | `PythonFilesystemPath`: Permission change target path                                        |

### Python sanitizers (6)

| Signature / receiver             | Local ID                          | Referencing sink | Limited context                                                                                      |
| -------------------------------- | --------------------------------- | ---------------- | ---------------------------------------------------------------------------------------------------- |
| `werkzeug.utils.secure_filename` | `ext16.python.werkzeug-filename`  | `os.mkdir`       | One nonempty leaf filename under an application-controlled directory; no authorization guarantee     |
| `django.utils.text.slugify`      | `ext16.python.django-slug`        | `os.mkdir`       | Default ASCII slug as one nonempty leaf component; no authorization guarantee                        |
| `urllib.parse.quote`             | `ext16.python.url-query-quote`    | `httpx.stream`   | One query value with trusted scheme, origin and separators; not URL authorization                    |
| `urllib.parse.quote_plus`        | `ext16.python.url-query-plus`     | `httpx.stream`   | One form/query value with trusted scheme, origin and separators; not URL authorization               |
| `json.dumps`                     | `ext16.python.json-literal`       | `dukpy.evaljs`   | Default serialization of a string as a complete double-quoted JSON literal; not an HTML script block |
| `simplejson.dumps`               | `ext16.python.simplejson-literal` | `dukpy.evaljs`   | Default serialization of a string as a complete double-quoted JSON literal; not an HTML script block |

### Java sources (6)

| Signature        | Receiver                                  | External boundary                  |
| ---------------- | ----------------------------------------- | ---------------------------------- |
| `queryParam`     | `io.javalin.http.Context`                 | Javalin query parameter            |
| `getContentType` | `jakarta.servlet.http.HttpServletRequest` | Servlet Content-Type header        |
| `getPayload`     | `org.springframework.messaging.Message`   | Spring Messaging payload           |
| `getBody`        | `com.rabbitmq.client.Delivery`            | RabbitMQ delivery body             |
| `asText`         | `play.mvc.Http.RequestBody`               | Play request body text             |
| `getString`      | `jakarta.json.JsonObject`                 | External Jakarta JSON object field |

### Java sinks (18)

| Signature                  | Receiver                                        | args  | Attribute / selected boundary                                                                                  |
| -------------------------- | ----------------------------------------------- | ----- | -------------------------------------------------------------------------------------------------------------- |
| `fetchStream`              | `org.jooq.DSLContext`                           | `0`   | `JavaSQLText`: jOOQ raw SQL stream text                                                                        |
| `fetchLazy`                | `org.jooq.DSLContext`                           | `0`   | `JavaSQLText`: jOOQ lazy raw SQL text                                                                          |
| `fetchMany`                | `org.jooq.DSLContext`                           | `0`   | `JavaSQLText`: jOOQ multiple-result raw SQL text                                                               |
| `sql`                      | `org.springframework.r2dbc.core.DatabaseClient` | `0`   | `JavaSQLText`: R2DBC SQL statement text                                                                        |
| `runScript`                | `org.apache.ibatis.jdbc.ScriptRunner`           | `0`   | `JavaSQLScript`: MyBatis SQL script reader                                                                     |
| `forceDelete`              | `org.apache.commons.io.FileUtils`               | `0`   | `JavaFilesystemPath`: Deletion target path                                                                     |
| `forceMkdir`               | `org.apache.commons.io.FileUtils`               | `0`   | `JavaFilesystemPath`: Directory creation path                                                                  |
| `writeStringToFile`        | `org.apache.commons.io.FileUtils`               | `0`   | `JavaFilesystemPath`: Text output path only                                                                    |
| `writeByteArrayToFile`     | `org.apache.commons.io.FileUtils`               | `0`   | `JavaFilesystemPath`: Binary output path only                                                                  |
| `moveFileToDirectory`      | `org.apache.commons.io.FileUtils`               | `0,1` | `JavaFilesystemPath`: Move source and destination paths                                                        |
| `copyDirectoryToDirectory` | `org.apache.commons.io.FileUtils`               | `0,1` | `JavaFilesystemPath`: Copy source and destination directories                                                  |
| `list`                     | `java.nio.file.Files`                           | `0`   | `JavaDirectoryListing`: Directory listing path                                                                 |
| `walk`                     | `java.nio.file.Files`                           | `0`   | `JavaDirectoryListing`: Directory traversal root                                                               |
| `connect`                  | `org.apache.commons.net.ftp.FTPClient`          | `0`   | `JavaNetworkHost`: FTP connection hostname                                                                     |
| `compileInline`            | `com.github.jknack.handlebars.Handlebars`       | `0`   | `JavaTemplateStructure`: Handlebars inline template source                                                     |
| `executeVoidScript`        | `com.eclipsesource.v8.V8`                       | `0`   | `JavaJavaScriptString`: Single/double quoted content in standalone JavaScript; never HTML or template literals |
| `setCssText`               | `org.w3c.dom.css.CSSStyleDeclaration`           | `0`   | `JavaCSSString`: One quoted CSS string; not a URL, full declaration or style HTML block                        |
| `selectFirst`              | `org.jsoup.nodes.Element`                       | `0`   | `JavaCSSSelector`: One CSS identifier after a fixed class selector prefix                                      |

### Java sanitizers (6)

| Signature / receiver                                                    | Local ID                              | Referencing sink    | Limited context                                                            |
| ----------------------------------------------------------------------- | ------------------------------------- | ------------------- | -------------------------------------------------------------------------- |
| `escapeEcmaScript` / `org.apache.commons.text.StringEscapeUtils`        | `ext16.java.commons-ecmascript`       | `executeVoidScript` | Quoted JavaScript string content only; not HTML or backtick templates      |
| `escapeJavaScript` / `org.unbescape.javascript.JavaScriptEscape`        | `ext16.java.unbescape-js`             | `executeVoidScript` | Quoted JavaScript string content only; not HTML or backtick templates      |
| `escapeJavaScriptMinimal` / `org.unbescape.javascript.JavaScriptEscape` | `ext16.java.unbescape-js-minimal`     | `executeVoidScript` | Quoted JavaScript string content only; not HTML or backtick templates      |
| `escapeCssString` / `org.unbescape.css.CssEscape`                       | `ext16.java.unbescape-css-string`     | `setCssText`        | One quoted CSS string only; not a URL, full declaration or HTML            |
| `escapeCssStringMinimal` / `org.unbescape.css.CssEscape`                | `ext16.java.unbescape-css-minimal`    | `setCssText`        | One quoted CSS string only; not a URL, full declaration or HTML            |
| `escapeCssIdentifier` / `org.unbescape.css.CssEscape`                   | `ext16.java.unbescape-css-identifier` | `selectFirst`       | One CSS selector identifier only; not arbitrary selectors or authorization |

## Meaning of contextual sanitizer tags

All 12 sanitizers explicitly use `sanitizerType: "FunctionCallSanitizer"`,
`sanitizerScenario: "SANITIZER.FILTER_BY_FUNCTIONCALL"`, `argNum: 1`, and
`args: ["0"]`. The return value receives the tag. Discarding the return value
does not sanitize the original input. Each ID is referenced only by its listed
sink; wrong-context uses do not obtain a matching sink tag. Extra-argument
overloads are deliberately excluded. Every sanitizer reference resolves locally.

The baseline retains tagged findings in SARIF. A tag records an encoding step
for review; it does not suppress a finding or prove that the surrounding program
has the required structure. The engine does not verify trusted prefixes, quote
delimiters, nonempty outputs or filesystem containment through these rules.

净化器只对返回值打标，并且只与表中对应的 sink 关联。基线保留带标签的 SARIF
发现，不会因为标签而自动消除结果。移除 sanitizer 应使标签消失，发现数量保持
一致；移除 source 应使测试发现归零。标签不能替代目标授权或周围语法结构的检查。

The Python filename tags require a single nonempty leaf name and an
application-controlled parent directory. Reject empty results and enforce access
control, collision policy and filesystem containment independently. Werkzeug
documents the possibility of an empty result for
[`secure_filename`](https://werkzeug.palletsprojects.com/en/stable/utils/#werkzeug.utils.secure_filename).
`slugify` is limited here to its default ASCII output.

URL quoting applies only to one query value after a trusted origin and fixed
separators; it does not authorize a URL or stop SSRF. The extra `safe` argument
can change delimiter handling and is excluded. See
[`urllib.parse` quoting](https://docs.python.org/3/library/urllib.parse.html#url-quoting).
JSON serializers supply a complete quoted string literal, without adding another
pair of quotes, in standalone JavaScript. They do not secure an HTML script
element, a template literal, or arbitrary code structure.

Java JavaScript encoders apply to single/double quoted string content. CSS string
encoders apply to one quoted string in a trusted declaration, and the identifier
encoder applies to one identifier after a trusted selector prefix. These tags do
not authorize CSS URLs, arbitrary declarations or arbitrary selectors. The
[Unbescape CSS API](https://www.unbescape.org/apidocs/unbescape/1.0/org/unbescape/css/CssEscape.html)
distinguishes identifier and string escaping; its
[JavaScript API](https://www.unbescape.org/apidocs/unbescape/1.0/org/unbescape/javascript/JavaScriptEscape.html)
describes quoted-string escaping. Apache Commons documents
[`escapeEcmaScript`](<https://commons.apache.org/proper/commons-text/apidocs/org/apache/commons/text/StringEscapeUtils.html#escapeEcmaScript(java.lang.String)>);
keep HTML and backtick-template handling outside this annotation.

## Global historical deduplication

The regression test reads `../../pr-deliverables/GIT_MANIFEST.json` dynamically,
visits every one of its 73 commits, enumerates A/M JSON paths with `git diff-tree`,
and reads each version with `git show`. It also enumerates and reads every tracked
JSON in `../../worktrees/baseline`, including test fixtures. If adjacent `../pr75`
exists, tracked, modified, staged and nonignored untracked JSONs are read too.
The manifest's `files` list and a selected PR whitelist are never used to limit
coverage. Windows Git worktree pointers are resolved read-only for WSL Git.

The recorded baseline has 554 JSONs, 553 parseable JSONs, 22 rule-bearing files
and 1,417 records. The single empty optional blacklist JSON is counted but has no
rules to parse. All 73 commits add 152 JSON versions, 82 rule-bearing versions and
2,200 records. The available PR75 worktree includes its 60 Go/PHP batch 15 rules:
556 inspected versions and 1,477 historical records. Combined: 1,262 JSON
versions, 128 rule-bearing versions, 5,094 records and 3,944 distinct projections.
The new packs have 60 records and 132 independent projections with zero internal
duplicates or historical intersections.

The independent identities are `(kind, fsig)`, `(calleeType, fsig)`,
`('source', path)` and sanitizer `id`; absent and empty receivers are normalized.
Changing language, receiver, scope, selected arguments or checker does not hide a
collision. Existing historical duplicates are not counted as new rules.

A SHA-256-checked, lossless compressed identity snapshot includes the base,
all 73 commits and the observed PR75 state. If the external manifest is absent,
the portable suite uses that complete snapshot. A present but incomplete manifest,
missing commit or changed historical rule document fails. Set
`YASA_REQUIRE_ALL_REFERENCES=1` to require live history. Optional path overrides:
`YASA_PR76_MANIFEST`, `YASA_PR76_REPOSITORY`, `YASA_BASELINE_ROOT`, `YASA_PR75_ROOT`.
Future available PR75 additions are audited live; portable results describe the
captured state only.

动态去重覆盖全部 73 个提交、完整基线及可用 PR75，不依赖清单的文件列表。便携
快照保存全部身份投影及逐提交校验信息；外部清单缺失时才回退。清单存在但历史
缺失时直接失败，不静默降级。测试还验证四种投影的伪装重复均被拒绝。

## Reproduce the verification

Install project dependencies normally or use the existing shared dependency
directory. From the checkout root, run the source and change-impact typechecks,
then the programmatic Mocha suite. The selector accepts `java`, `python` or
`schema`; leaving it unset runs both analyzers and requires both parsers.

```powershell
npx tsc --noEmit
npx tsc -p tsconfig.change-impact.json --noEmit
$env:YASA_EXT16_LANGUAGE = 'java'
$env:YASA_REQUIRE_ALL_REFERENCES = '1'
node --require tsx/cjs -e "const Mocha=require('mocha'); const m=new Mocha({timeout:900000,reporter:'json'}); m.addFile('test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch16.ts'); m.run(n=>{process.exitCode=n?1:0});"
```

The suite writes ignored evidence under `logs/pr76-validation-artifacts`, including
the exported `run-linux.sh` harness. The harness expects a gzip tar archive with
Linux-compatible `node_modules` plus `tools/node`, `tools/esbuild`, and the real
`tools/uast4py`; provide it through `YASA_LINUX_RUNTIME_ARCHIVE`. In this contest
workspace the default is the existing PR65 runtime archive. No runtime or dependency
files in another worktree are changed.

Package the current checkout inputs and their hashes before invoking WSL:

```powershell
@'
import hashlib,json,pathlib,tarfile
root=pathlib.Path.cwd(); out=root/'logs/pr76-validation-artifacts'
manifest={}
with tarfile.open(out/'linux-inputs.tar.gz','w:gz') as archive:
    for name in ['src','resource','package.json','tsconfig.json',
                 'test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch16.ts']:
        target=root/name
        archive.add(target,arcname=name)
        for file in target.rglob('*') if target.is_dir() else [target]:
            if file.is_file():
                manifest[file.relative_to(root).as_posix()]=hashlib.sha256(file.read_bytes()).hexdigest()
(out/'linux-input-sha256.json').write_text(json.dumps(manifest,indent=2),encoding='utf-8')
'@ | python -
$checkoutWsl = (wsl -d Ubuntu-24.04 -- wslpath -u (Get-Location).Path).Trim()
wsl -d Ubuntu-24.04 -u root -- bash "$checkoutWsl/logs/pr76-validation-artifacts/run-linux.sh"
wsl -d Ubuntu-24.04 -u root -- mountpoint -q "$checkoutWsl/logs/pr76-validation-artifacts/linux-runtime"
# mountpoint must report a non-mount (32, or 1 on some versions), never 0.
```

The shell harness mounts a private tmpfs, extracts Linux tools and exact current
checkout inputs, verifies all 339 input hashes, and runs programmatic Mocha with
`YASA_EXT16_LANGUAGE=python`. It sets `NODE_PATH` to `YASA-Engine/node_modules`.
`trap cleanup EXIT` archives results and unmounts on success or failure; failed
unmounting returns a failing status. No parser or analyzer is stubbed.

For a portable schema/loader/audit run, set `YASA_EXT16_LANGUAGE=schema`, unset
`YASA_REQUIRE_ALL_REFERENCES`, and point `YASA_PR76_MANIFEST` at a nonexistent path.
The checker registry falls back to the checkout if the baseline is also absent.
This mode deliberately does not run CLI integration tests.

The real analyzer matrix covers every source, every sink and every sanitizer,
constants, clean sanitizer inputs, reassignment, unselected arguments, both path
arguments for links/copies/moves, excluded arities and wrong qualifiers/receivers.
Three fresh CLI processes per language test production, sources removed and
sanitizers removed. Assertions check completed diagnostic summaries, exact
entrypoint/finding counts, SARIF 2.1.0, sink lines and attributes, source-to-sink
snippets and exact contextual tag IDs. Empty-result scans must explicitly report
zero findings; the baseline does not emit an empty SARIF file.

Finish with formatting and whitespace checks over the four added files:

```powershell
npx prettier --check resource/example-rule-config/rule_config_python_extended_ext16.json resource/example-rule-config/rule_config_java_extended_ext16.json test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch16.ts docs/guide/extended-python-java-ruleconfigs-batch16.md
git diff --check
git diff --cached --check
```

提交前移除临时 `node_modules` 目录联接和根 `report/`，确认只有四个新增文件，
再导出补丁并对未修改基线执行 `git apply --check --index`。WSL 运行时、原始诊断、
SARIF 和 Mocha 报告保留在忽略的日志目录中，均不进入补丁。
