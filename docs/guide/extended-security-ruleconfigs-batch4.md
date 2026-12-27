# Extended microservices RuleConfig packs, batch 4

Four opt-in packs add exactly **60 rules: 15 per language**, each with three
request sources, nine review sinks and three contextual return-value sanitizers.
The patch adds six files and modifies no existing file. Activate one pack with
its language's analyzer and default input checker plus `sanitizer`.

| Language | Pack in `resource/example-rule-config/`      | Analyzer         | Checker                   |
| -------- | -------------------------------------------- | ---------------- | ------------------------- |
| Go       | `rule_config_go_microservices_ext4.json`     | `GoAnalyzer`     | `taint_flow_go_input`     |
| Python   | `rule_config_python_microservices_ext4.json` | `PythonAnalyzer` | `taint_flow_python_input` |
| Java     | `rule_config_java_microservices_ext4.json`   | `JavaAnalyzer`   | `taint_flow_java_input`   |
| PHP      | `rule_config_php_enterprise_ext4.json`       | `PhpAnalyzer`    | `taint_flow_php_input`    |

## Complete inventory

Arguments are zero-based explicit call arguments, excluding the receiver.
`return` means a call-return source or sanitizer. The API column records the
configured receiver/package and signature separately; imported receiver type
matching uses the existing engine. Python dotted signatures retain their
qualified member spelling. Source scope is `all` files / `all` functions.

|   # | Language | Kind      | API (`calleeType :: fsig` when typed)                                | Selected arguments | Review context or sanitizer ID |
| --: | -------- | --------- | -------------------------------------------------------------------- | ------------------ | ------------------------------ |
|   1 | go       | source    | `github.com/go-chi/chi/v5 :: URLParam`                               | return             | `request data`                 |
|   2 | go       | source    | `*fasthttp.RequestCtx :: PostBody`                                   | return             | `request data`                 |
|   3 | go       | source    | `*fasthttp.RequestCtx :: UserValue`                                  | return             | `request data`                 |
|   4 | go       | sink      | `os :: Chdir`                                                        | 0                  | `GoPathTraversal`              |
|   5 | go       | sink      | `os :: Truncate`                                                     | 0                  | `GoPathTraversal`              |
|   6 | go       | sink      | `os :: Chmod`                                                        | 0                  | `GoPathTraversal`              |
|   7 | go       | sink      | `os :: Link`                                                         | 0, 1               | `GoPathTraversal`              |
|   8 | go       | sink      | `net :: Dial`                                                        | 1                  | `GoNetworkDestination`         |
|   9 | go       | sink      | `os/exec :: LookPath`                                                | 0                  | `GoExecutableSelection`        |
|  10 | go       | sink      | `regexp :: MustCompile`                                              | 0                  | `GoRegexInjection`             |
|  11 | go       | sink      | `go/parser :: ParseExpr`                                             | 0                  | `GoExpressionParsing`          |
|  12 | go       | sink      | `fmt :: Fprint`                                                      | 1                  | `GoHTMLText`                   |
|  13 | go       | sanitizer | `strconv :: Quote`                                                   | return             | `ext4.go.quoted-literal`       |
|  14 | go       | sanitizer | `strconv :: QuoteToASCII`                                            | return             | `ext4.go.ascii-literal`        |
|  15 | go       | sanitizer | `html/template :: HTMLEscaper`                                       | return             | `ext4.go.html-text`            |
|  16 | python   | source    | `request.get_cookie`                                                 | return             | `request data`                 |
|  17 | python   | source    | `request.args.get`                                                   | return             | `request data`                 |
|  18 | python   | source    | `request.form.get`                                                   | return             | `request data`                 |
|  19 | python   | sink      | `marshal.loads`                                                      | 0                  | `PythonUnsafeDeserialization`  |
|  20 | python   | sink      | `shelve.open`                                                        | 0                  | `PythonPathTraversal`          |
|  21 | python   | sink      | `urllib.request.urlretrieve`                                         | 0, 1               | `PythonURLRetrieval`           |
|  22 | python   | sink      | `tempfile.mktemp`                                                    | 2                  | `PythonTemporaryDirectory`     |
|  23 | python   | sink      | `httpx.post`                                                         | 0                  | `PythonSSRF`                   |
|  24 | python   | sink      | `httpx.put`                                                          | 0                  | `PythonSSRF`                   |
|  25 | python   | sink      | `jinja2.Environment.from_string`                                     | 0                  | `PythonTemplateInjection`      |
|  26 | python   | sink      | `lxml.etree.XML`                                                     | 0                  | `PythonXMLParsing`             |
|  27 | python   | sink      | `sanic.response.html`                                                | 0                  | `PythonHTMLFragment`           |
|  28 | python   | sanitizer | `tornado.escape.xhtml_escape`                                        | return             | `ext4.python.xhtml`            |
|  29 | python   | sanitizer | `django.utils.html.conditional_escape`                               | return             | `ext4.python.conditional-html` |
|  30 | python   | sanitizer | `nh3.clean`                                                          | return             | `ext4.python.nh3`              |
|  31 | java     | source    | `io.vertx.core.http.HttpServerRequest :: getParam`                   | return             | `request data`                 |
|  32 | java     | source    | `io.vertx.ext.web.RoutingContext :: getBodyAsString`                 | return             | `request data`                 |
|  33 | java     | source    | `io.vertx.ext.web.RoutingContext :: pathParam`                       | return             | `request data`                 |
|  34 | java     | sink      | `java.sql.Statement :: addBatch`                                     | 0                  | `JavaSqlInjection`             |
|  35 | java     | sink      | `java.sql.Statement :: executeUpdate`                                | 0                  | `JavaSqlInjection`             |
|  36 | java     | sink      | `org.springframework.expression.ExpressionParser :: parseExpression` | 0                  | `JavaExpressionInjection`      |
|  37 | java     | sink      | `java.nio.file.Files :: deleteIfExists`                              | 0                  | `JavaPathTraversal`            |
|  38 | java     | sink      | `java.nio.file.Files :: readAttributes`                              | 0                  | `JavaPathTraversal`            |
|  39 | java     | sink      | `org.springframework.jdbc.core.JdbcTemplate :: queryForList`         | 0                  | `JavaSqlInjection`             |
|  40 | java     | sink      | `java.net.URLClassLoader :: newInstance`                             | 0                  | `JavaRemoteClassLoading`       |
|  41 | java     | sink      | `Socket`                                                             | 0                  | `JavaNetworkDestination`       |
|  42 | java     | sink      | `java.io.PrintWriter :: format`                                      | 1                  | `JavaHTMLAttribute`            |
|  43 | java     | sanitizer | `org.owasp.encoder.Encode :: forHtmlAttribute`                       | return             | `ext4.java.html-attribute`     |
|  44 | java     | sanitizer | `org.owasp.encoder.Encode :: forHtmlUnquotedAttribute`               | return             | `ext4.java.unquoted-attribute` |
|  45 | java     | sanitizer | `org.owasp.esapi.Encoder :: encodeForHTMLAttribute`                  | return             | `ext4.java.esapi-attribute`    |
|  46 | php      | source    | `Slim\Http\Request :: getParsedBody`                                 | return             | `request data`                 |
|  47 | php      | source    | `Slim\Http\Request :: getQueryParam`                                 | return             | `request data`                 |
|  48 | php      | source    | `Slim\Http\Request :: getServerParam`                                | return             | `request data`                 |
|  49 | php      | sink      | `pg_send_query`                                                      | 1                  | `PhpSqlInjection`              |
|  50 | php      | sink      | `pg_send_query_params`                                               | 1                  | `PhpSqlInjection`              |
|  51 | php      | sink      | `pg_prepare`                                                         | 2                  | `PhpSqlInjection`              |
|  52 | php      | sink      | `ldap_modify`                                                        | 1                  | `PhpLDAPDistinguishedName`     |
|  53 | php      | sink      | `gzopen`                                                             | 0                  | `PhpPathTraversal`             |
|  54 | php      | sink      | `parse_ini_file`                                                     | 0                  | `PhpPathTraversal`             |
|  55 | php      | sink      | `highlight_file`                                                     | 0                  | `PhpPathTraversal`             |
|  56 | php      | sink      | `readgzfile`                                                         | 0                  | `PhpPathTraversal`             |
|  57 | php      | sink      | `print_r`                                                            | 0                  | `PhpHTMLText`                  |
|  58 | php      | sanitizer | `esc_html`                                                           | return             | `ext4.php.html`                |
|  59 | php      | sanitizer | `esc_attr`                                                           | return             | `ext4.php.attribute`           |
|  60 | php      | sanitizer | `esc_textarea`                                                       | return             | `ext4.php.textarea`            |

## Five-reference deduplication proof

The audit reads **every example JSON** in the baseline, PR29, PR36 and PR43,
and every example JSON at PR4 commit `1ca2046` via `git ls-tree` / `git show`.
It examines 67 files, including their unchanged baseline copies. Existing
reference-to-reference overlaps remain historical; the requirement checked here
is that every new PR51 identity is absent from their union and unique in PR51.

Each rule is projected independently to `(kind, fsig)` and, when typed,
`(calleeType, fsig)`; field sources additionally project to `(source, path)`.
Projection collisions fail even across languages, checker IDs, attributes,
argument positions and receiver type variants. An API already covered as a sink
cannot be counted again by adding a type qualifier or changing its argument.

| Reference | Example JSON files | Distinct kind/signature or source/path identities | All identity projections | SHA-256 of sorted projection keys joined with LF, no final LF      |
| --------- | -----------------: | ------------------------------------------------: | -----------------------: | ------------------------------------------------------------------ |
| baseline  |                 11 |                                               676 |                     1031 | `ac9bf1a61aa73bd2f91faf3fcb4b2e2df922637b80f568b49fe56387ae56f675` |
| PR4       |                 12 |                                               689 |                     1044 | `a9ec5c04b990de1c398da62a2e07a5899eafc8f42e7f4fa5366dee5dad2630da` |
| PR29      |                 14 |                                               700 |                     1069 | `4b23a54dc40eac59b7808832a6f022d7d11f8e7501c95bcb7b042158fdefb487` |
| PR36      |                 15 |                                               736 |                     1110 | `29f06b0437e72e2efd9c08f6250f40c859cd0d5a50cce7b08dda0dffbbdf1ffe` |
| PR43      |                 15 |                                               736 |                     1122 | `1fe0bac116d237ba93408bc2944969c8faa72d99d96861857c980ac9101e33a7` |

The five-reference union contains **829 kind/signature or source/path identities**
and **1,248 projections**. The suite embeds the **217 projections** absent from
the checked-in baseline as a portable historical snapshot. PR51 adds **60 distinct
rules and 92 projections**, with **zero historical or batch-internal collisions**.
Available reference directories are always audited dynamically, including every
JSON in each directory. A missing explicitly configured reference fails.
`YASA_REQUIRE_ALL_REFERENCES=1` requires all five live references and fails if any
cannot be read. The checkout's other example JSON files are also checked.

Optional reference overrides are `YASA_BASELINE_ROOT`, `YASA_PR4_ROOT`,
`YASA_PR29_ROOT`, `YASA_PR36_ROOT` and `YASA_PR43_ROOT`, each pointing to a
checkout containing `resource/example-rule-config/`. Without an override, sibling
paths follow the task's `worktrees/` / `worktrees-wave*/` layout. PR4 uses commit
`1ca2046` if no explicit checkout is supplied. Standalone checkouts retain
historical coverage through the embedded snapshot and local baseline configs.
The audit writes hashes and file counts under `logs/pr51-validation-artifacts/`.

Earlier packs already contain many initial candidate APIs: Go `Exec`, `Select`,
`Find`, `Open`, `RemoveAll`, `QuoteMeta`; Python `httpx.get`, `yaml.unsafe_load`,
`shlex.quote`, `bleach.clean`, `markupsafe.escape`; Java `eval`, `lookup`,
`createNativeQuery`, `forHtml`, `escapeHtml4`, `encode`; PHP `file_put_contents`,
`mysqli_multi_query`, `loadXML`, `unserialize`, `htmlspecialchars`, `filter_var`,
`escapeshellcmd`, `basename`. The inventory uses distinct APIs rather than
recounting those signatures.

## Analyzer and sanitizer semantics

Go and Python use the official YASA-UAST `uast4go` and `uast4py` executables.
This base's Java and PHP parsers are the production npm packages
`@ant-yasa/uast-parser-java-js` and `@ant-yasa/uast-parser-php` (the latter uses
tree-sitter WASM). This version has no standalone `uast4j` / `uast4php` CLI
integration. Tests exercise the actual parser paths used by each analyzer.

Every sanitizer uses `FunctionCallSanitizer`,
`SANITIZER.FILTER_BY_FUNCTIONCALL`, input argument 0, and exactly one explicit
argument (`argNum: 1`). Only returned values receive sanitizer tags. Ignoring a
sanitizer's return keeps the original input unmitigated. Sinks reference specific
sanitizer IDs; unrelated contexts retain unmitigated findings. Raw SARIF retains
annotated findings, so consumers distinguish mitigation using
`matchedSanitizerTags`; the engine does not remove those records.

- Go `strconv.Quote` and `QuoteToASCII` produce complete Go string literals and
  apply only to the `go/parser.ParseExpr` review boundary. They do not validate
  paths or executable names. `template.HTMLEscaper` applies to HTML text output.
  Parsing an expression is a review boundary, not evidence of execution.
- Python Tornado XHTML escaping and Django conditional escaping apply to HTML
  output. The Django rule assumes ordinary untrusted strings; custom `__html__`
  implementations and pretrusted `SafeString` provenance are outside this pack.
  `nh3.clean` models the default one-argument policy. A call with custom options
  deliberately remains unmitigated. HTML cleaning does not validate file paths.
- Java OWASP Encoder and ESAPI encoders apply to quoted HTML attribute text.
  The `format` rule selects the first substitution argument (index 1), assuming
  a trusted format string for an HTML attribute. It does not infer arbitrary
  formatting contexts or cover additional variadic substitutions.
- PHP WordPress `esc_html`, `esc_attr` and `esc_textarea` encode the tested string
  into safe HTML text. This assumes the standard unmodified WordPress escaping
  behavior. The `print_r` review boundary assumes its default emitting form in
  an HTML response; `print_r(value, true)` returning a string is outside this
  intended call shape. These encoders do not sanitize database queries or paths.

Go `fmt.Fprint` selects its first data argument (index 1); additional variadic
output is outside this rule's selection. Python `urlretrieve` checks both URL
and destination path. `tempfile.mktemp` selects the directory argument at index 2;
it does not make that API's inherent race safe. XML and marshal parsing are
conservative untrusted-input review boundaries whose exploitability depends on
parser options, versions and downstream use. `ldap_modify` checks a tainted
distinguished name, not an LDAP search filter. Slim sources target Slim 3's
`Slim\Http\Request`; they do not claim every PSR-7 implementation or Slim 4.
Flask/Bottle Python source signatures require the conventional `request` spelling.
No framework callback discovery or shared engine changes are added.

API semantics are documented by the primary sources:
[Go strconv](https://pkg.go.dev/strconv),
[Go template](https://pkg.go.dev/html/template),
[Tornado escaping](https://www.tornadoweb.org/en/stable/escape.html),
[nh3](https://nh3.readthedocs.io/en/latest/),
[OWASP Java Encoder](https://owasp.org/projects/java-encoder),
[Slim 3 requests](https://www.slimframework.com/docs/v3/objects/request.html),
[WordPress esc_html](https://developer.wordpress.org/reference/functions/esc_html/),
[WordPress esc_attr](https://developer.wordpress.org/reference/functions/esc_attr/),
[PHP print_r](https://www.php.net/manual/en/function.print-r.php), and
[PHP ldap_modify](https://www.php.net/manual/en/function.ldap-modify.php).

## Exact CLI examples

Run from the repository root with dependencies installed. Define `PROJECT` as
the directory to analyze and `SDK` as a real YASA-UAST SDK directory containing
`uast4go/uast4go` and `uast4py/uast4py`. The SDK flag also accepts the executable
itself. Use Linux/WSL for the released Linux Go/Python binaries.

```bash
node --require tsx/cjs src/main.ts "$PROJECT" --language go --analyzer GoAnalyzer --checkerIds taint_flow_go_input sanitizer --ruleConfigFile resource/example-rule-config/rule_config_go_microservices_ext4.json --uastSDKPath "$SDK" --report logs/ext4-go
node --require tsx/cjs src/main.ts "$PROJECT" --language python --analyzer PythonAnalyzer --checkerIds taint_flow_python_input sanitizer --ruleConfigFile resource/example-rule-config/rule_config_python_microservices_ext4.json --uastSDKPath "$SDK" --report logs/ext4-python
node --require tsx/cjs src/main.ts "$PROJECT" --language java --analyzer JavaAnalyzer --checkerIds taint_flow_java_input sanitizer --ruleConfigFile resource/example-rule-config/rule_config_java_microservices_ext4.json --report logs/ext4-java
node --require tsx/cjs src/main.ts "$PROJECT" --language php --analyzer PhpAnalyzer --checkerIds taint_flow_php_input sanitizer --ruleConfigFile resource/example-rule-config/rule_config_php_enterprise_ext4.json --report logs/ext4-php
```

The regression suite additionally generates a CLI configuration that disables
default/external pack merging except for the explicitly selected rules, sets
one parser worker, disables saved contexts, and provides exact custom
entrypoints under `ONLY_CUSTOM`. It writes a separate immutable copy of each
rule configuration per scan. This isolates the new rules from implicit
framework source collectors while exercising production parser/analyzer/output
code. All generated fixtures are analyzed as inert text and never executed.

## Regression commands

```bash
npx tsc --noEmit
npx tsc -p tsconfig.change-impact.json --noEmit
npx mocha --require tsx/cjs test/rules-basic-handler/test-extended-framework-ruleconfigs-batch4.ts
npx prettier --check resource/example-rule-config/rule_config_go_microservices_ext4.json resource/example-rule-config/rule_config_python_microservices_ext4.json resource/example-rule-config/rule_config_java_microservices_ext4.json resource/example-rule-config/rule_config_php_enterprise_ext4.json test/rules-basic-handler/test-extended-framework-ruleconfigs-batch4.ts docs/guide/extended-security-ruleconfigs-batch4.md
git diff --check
```

The full suite needs both parsers (`YASA_UAST_SDK_PATH` or `YASA_UAST4GO` and
`YASA_UAST4PY`). A missing parser is a failure, never a skipped gate. To split
runtimes, use Mocha `--grep 'batch 4 (?!go real analyzer|python real analyzer)'`
on Windows for schema/dedup/loader checks plus Java/PHP CLI; use
`--grep 'batch 4 (go|python) real analyzer'` under WSL for Go/Python CLI.

The installed Mocha 8 CLI's yargs wrapper is incompatible with the validation
host's Node 26 module detection. The following equivalent programmatic Mocha
invocation avoids that wrapper without changing dependencies. Run it with the
same platform-appropriate parser environment; set `YASA_EXT4_GREP` to either
pattern above to select the runtime half, or omit it for the complete suite.

```bash
node --require tsx/cjs -e 'const M=require("mocha");const m=new M({reporter:"spec",timeout:780000,grep:new RegExp(process.env.YASA_EXT4_GREP||".*")});m.addFile("test/rules-basic-handler/test-extended-framework-ruleconfigs-batch4.ts");m.loadFiles();m.run(n=>{process.exitCode=n?1:0})'
```

On Windows PowerShell use `npx.cmd` when script execution policy blocks
`npx.ps1`. For WSL, select native Linux Node and esbuild; a Windows esbuild
binary cannot service the Linux process. Validation used a temporary
`node_modules` junction on Windows and an isolated tmpfs runtime mounted under
the worktree's ignored validation-artifact directory for Linux. Its copied
source/configuration files were identical to the checkout. Reports and
diagnostics were exported back into that same artifact directory.

Every language runs three independent CLI scans: production rules,
sources removed, and sanitizers removed. Checks require completed diagnostics,
all configured entrypoints, SARIF 2.1.0, exact result counts, correct sink rules,
positive source and sink locations, and real trace snippets. Every source,
sink and sanitizer is covered. Positive cases remain unmitigated after sanitizer
removal; source removal must eliminate every finding. Constant arguments,
reassigned constants and unselected arguments must stay clean. Additional
controls cover both Go link paths, both Python retrieval arguments and a custom
nh3 policy. Zero findings in this finite control matrix are not a production
false-positive-rate estimate.

## Recorded validation

- **5-way deduplication audit**: Audited all 67 example JSON files across baseline (`11`), PR4 (`12`), PR29 (`14`), PR36 (`15`), and PR43 (`15`) — **829** historical identities / **1,248** projections vs **60** new PR51 rules / **92** new projections = **0 collisions** (both cross-reference and batch-internal).
- **Real 4-language end-to-end CLI scans** (production, sources-removed, and sanitizers-removed):
  - **Go (`GoAnalyzer` + official `uast4go` in WSL)**: 33 cases -> `40` production findings, `0` without-sources, `40` without-sanitizers.
  - **Python (`PythonAnalyzer` + official `uast4py` in WSL)**: 34 cases -> `23` production findings, `0` without-sources, `23` without-sanitizers.
  - **Java (`JavaAnalyzer` + `@ant-yasa/uast-parser-java-js`)**: 32 cases -> `21` production findings, `0` without-sources, `21` without-sanitizers.
  - **PHP (`PhpAnalyzer` + `@ant-yasa/uast-parser-php`)**: 32 cases -> `21` production findings, `0` without-sources, `21` without-sanitizers.
- **TypeScript & Hygiene**: `tsc --noEmit` PASS, `tsc -p tsconfig.change-impact.json --noEmit` PASS, Prettier `--check` on all 6 new files PASS, `git diff --check` PASS.

Temporary root `node_modules` and `report/` must be absent before committing.
All runtime fixtures, scan logs, deduplication hashes and reports remain under
gitignored `logs/pr51-validation-artifacts/`; only the four packs, regression
suite and this guide enter the patch.
