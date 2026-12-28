# Extended cloud-native RuleConfig packs, batch 5

Four opt-in packs add **60 distinct rules**, exactly **3 sources, 9 sinks and
3 contextual return-value sanitizers per language**. This patch adds six files;
it leaves the existing engine, manifests, checker configurations and examples
unchanged. All generated test inputs are inert source text analyzed by YASA;
the fixtures' filesystem, database and network operations are never executed.

| Language | Pack in `resource/example-rule-config/`    | Analyzer             | Input checker             |
| -------- | ------------------------------------------ | -------------------- | ------------------------- |
| Go       | `rule_config_go_cloudnative_ext5.json`     | `GoAnalyzer`         | `taint_flow_go_input`     |
| Python   | `rule_config_python_cloudnative_ext5.json` | `PythonAnalyzer`     | `taint_flow_python_input` |
| Java     | `rule_config_java_cloudnative_ext5.json`   | `JavaAnalyzer`       | `taint_flow_java_input`   |
| JS/TS    | `rule_config_js_cloudnative_ext5.json`     | `JavaScriptAnalyzer` | `taint_flow_js_input`     |

Enable the input checker together with `sanitizer`. Each pack is a one-element
RuleConfig array and applies to a single language. Arguments below are explicit
zero-based arguments and exclude the receiver. All sources have `scopeFile:
"all"` and `scopeFunc: "all"`. Sanitizers select argument 0, require exactly one
explicit argument (`argNum: 1`), and tag only the returned value.

## Complete 60-rule inventory

The API column uses `calleeType :: fsig` for typed rules. Untyped dotted source
signatures and JS field paths retain their configured spelling.

|   # | Language   | Kind      | API or field path                                              | Selected value | Review context or sanitizer ID |
| --: | ---------- | --------- | -------------------------------------------------------------- | -------------- | ------------------------------ |
|   1 | go         | source    | `args.Peek`                                                    | return         | `request data`                 |
|   2 | go         | source    | `header.PeekCookie`                                            | return         | `request data`                 |
|   3 | go         | source    | `uri.LastPathSegment`                                          | return         | `request data`                 |
|   4 | go         | sink      | `os :: Mkdir`                                                  | 0              | `GoPathTraversal`              |
|   5 | go         | sink      | `os :: Chown`                                                  | 0              | `GoPathTraversal`              |
|   6 | go         | sink      | `os :: Lchown`                                                 | 0              | `GoPathTraversal`              |
|   7 | go         | sink      | `os :: Readlink`                                               | 0              | `GoPathTraversal`              |
|   8 | go         | sink      | `os :: Lstat`                                                  | 0              | `GoPathTraversal`              |
|   9 | go         | sink      | `net :: Listen`                                                | 1              | `GoNetworkBinding`             |
|  10 | go         | sink      | `net/http :: Redirect`                                         | 2              | `GoOpenRedirect`               |
|  11 | go         | sink      | `regexp :: MatchString`                                        | 0              | `GoRegexInjection`             |
|  12 | go         | sink      | `go/parser :: ParseExprFrom`                                   | 2              | `GoExpressionParsing`          |
|  13 | go         | sanitizer | `strconv :: QuoteToGraphic`                                    | return         | `ext5.go.string-literal`       |
|  14 | go         | sanitizer | `strconv :: QuoteRune`                                         | return         | `ext5.go.rune-literal`         |
|  15 | go         | sanitizer | `strconv :: QuoteRuneToASCII`                                  | return         | `ext5.go.ascii-rune-literal`   |
|  16 | python     | source    | `request.get_body_argument`                                    | return         | `request data`                 |
|  17 | python     | source    | `request.get_query_argument`                                   | return         | `request data`                 |
|  18 | python     | source    | `request.get_header`                                           | return         | `request data`                 |
|  19 | python     | sink      | `os.unlink`                                                    | 0              | `PythonPathTraversal`          |
|  20 | python     | sink      | `os.rmdir`                                                     | 0              | `PythonPathTraversal`          |
|  21 | python     | sink      | `shutil.copyfile`                                              | 0, 1           | `PythonPathTraversal`          |
|  22 | python     | sink      | `httpx.delete`                                                 | 0              | `PythonSSRF`                   |
|  23 | python     | sink      | `httpx.patch`                                                  | 0              | `PythonSSRF`                   |
|  24 | python     | sink      | `requests.request`                                             | 1              | `PythonSSRF`                   |
|  25 | python     | sink      | `regex.compile`                                                | 0              | `PythonRegexInjection`         |
|  26 | python     | sink      | `lxml.etree.parse`                                             | 0              | `PythonXMLFileParsing`         |
|  27 | python     | sink      | `starlette.responses.HTMLResponse`                             | 0              | `PythonHTMLFragment`           |
|  28 | python     | sanitizer | `markupsafe.Markup.escape`                                     | return         | `ext5.python.markup-escape`    |
|  29 | python     | sanitizer | `xml.sax.saxutils.quoteattr`                                   | return         | `ext5.python.quoted-attribute` |
|  30 | python     | sanitizer | `django.utils.html.json_script`                                | return         | `ext5.python.json-script`      |
|  31 | java       | source    | `jakarta.servlet.http.HttpServletRequest :: getQueryString`    | return         | `request data`                 |
|  32 | java       | source    | `jakarta.servlet.http.HttpServletRequest :: getServletPath`    | return         | `request data`                 |
|  33 | java       | source    | `jakarta.servlet.http.HttpServletRequest :: getRequestURI`     | return         | `request data`                 |
|  34 | java       | sink      | `java.sql.Statement :: executeLargeUpdate`                     | 0              | `JavaSqlInjection`             |
|  35 | java       | sink      | `java.nio.file.Files :: newInputStream`                        | 0              | `JavaPathTraversal`            |
|  36 | java       | sink      | `java.nio.file.Files :: newOutputStream`                       | 0              | `JavaPathTraversal`            |
|  37 | java       | sink      | `java.nio.file.Files :: createDirectory`                       | 0              | `JavaPathTraversal`            |
|  38 | java       | sink      | `java.nio.file.Files :: createDirectories`                     | 0              | `JavaPathTraversal`            |
|  39 | java       | sink      | `org.springframework.web.client.RestTemplate :: exchange`      | 0              | `JavaSSRF`                     |
|  40 | java       | sink      | `org.springframework.web.client.RestTemplate :: postForObject` | 0              | `JavaSSRF`                     |
|  41 | java       | sink      | `javax.naming.Context :: lookupLink`                           | 0              | `JavaNamingLookup`             |
|  42 | java       | sink      | `org.springframework.http.ResponseEntity.BodyBuilder :: body`  | 0              | `JavaHTMLFragment`             |
|  43 | java       | sanitizer | `org.springframework.web.util.HtmlUtils :: htmlEscapeDecimal`  | return         | `ext5.java.decimal-html`       |
|  44 | java       | sanitizer | `org.springframework.web.util.HtmlUtils :: htmlEscapeHex`      | return         | `ext5.java.hex-html`           |
|  45 | java       | sanitizer | `org.unbescape.html.HtmlEscape :: escapeHtml5`                 | return         | `ext5.java.html5`              |
|  46 | javascript | source    | `event.rawPath`                                                | field value    | `request data`                 |
|  47 | javascript | source    | `event.rawQueryString`                                         | field value    | `request data`                 |
|  48 | javascript | source    | `event.requestContext.http.path`                               | field value    | `request data`                 |
|  49 | javascript | sink      | `fs.promises.rm`                                               | 0              | `NodejsPathTraversal`          |
|  50 | javascript | sink      | `fs.promises.mkdir`                                            | 0              | `NodejsPathTraversal`          |
|  51 | javascript | sink      | `fs.promises.copyFile`                                         | 0, 1           | `NodejsPathTraversal`          |
|  52 | javascript | sink      | `fs.promises.rename`                                           | 0, 1           | `NodejsPathTraversal`          |
|  53 | javascript | sink      | `fs.promises.access`                                           | 0              | `NodejsPathTraversal`          |
|  54 | javascript | sink      | `axios.delete`                                                 | 0              | `NodejsSSRF`                   |
|  55 | javascript | sink      | `axios.put`                                                    | 0              | `NodejsSSRF`                   |
|  56 | javascript | sink      | `undici.fetch`                                                 | 0              | `NodejsSSRF`                   |
|  57 | javascript | sink      | `h3.send`                                                      | 1              | `NodejsHTMLFragment`           |
|  58 | javascript | sanitizer | `entities.encodeXML`                                           | return         | `ext5.js.xml-entities`         |
|  59 | javascript | sanitizer | `entities.encodeHTML`                                          | return         | `ext5.js.html-entities`        |
|  60 | javascript | sanitizer | `he.escape`                                                    | return         | `ext5.js.he-escape`            |

## Six-reference deduplication proof

Before choosing rules, the audit parsed every example JSON in the baseline,
PR29, PR36, PR43 and PR51 directories and every example JSON at PR4 commit
`1ca2046` using `git ls-tree` and `git show`. It inspected **82 files**, including
historical baseline copies. The regression suite dynamically rereads all JSON
files in every available reference and the checkout's other example packs.

The three independent projections are `(kind, fsig)`, `(calleeType, fsig)` and
`(source, path)`. A language, receiver type, checker ID, attribute or argument
change cannot disguise an existing kind/signature identity. The audit checks
each new projection against the union of all references and against every other
new rule. Historical overlaps between the references are retained; the new
batch introduces **zero historical and zero internal collisions**.

Hashes below are SHA-256 of sorted distinct textual projection keys joined by
LF with no final LF, in UTF-8. Keys use `source:`, `sink:`, `sanitizer:` and
`callee:` prefixes, as implemented by `identities()` in the suite.

| Reference | Example JSON files | Kind/signature or source/path identities | All projections | Inventory SHA-256                                                  |
| --------- | -----------------: | ---------------------------------------: | --------------: | ------------------------------------------------------------------ |
| baseline  |                 11 |                                      676 |            1031 | `ac9bf1a61aa73bd2f91faf3fcb4b2e2df922637b80f568b49fe56387ae56f675` |
| PR4       |                 12 |                                      689 |            1044 | `a9ec5c04b990de1c398da62a2e07a5899eafc8f42e7f4fa5366dee5dad2630da` |
| PR29      |                 14 |                                      700 |            1069 | `4b23a54dc40eac59b7808832a6f022d7d11f8e7501c95bcb7b042158fdefb487` |
| PR36      |                 15 |                                      736 |            1110 | `29f06b0437e72e2efd9c08f6250f40c859cd0d5a50cce7b08dda0dffbbdf1ffe` |
| PR43      |                 15 |                                      736 |            1122 | `1fe0bac116d237ba93408bc2944969c8faa72d99d96861857c980ac9101e33a7` |
| PR51      |                 15 |                                      736 |            1117 | `7aa335aca689bad97d8d640e66d72c1054ffb9ca81f45e616cc84c6a9c8fc7b4` |

The union contains **889 kind/signature or source/path identities** and
**1,334 projections**. The new batch adds **60 identities / 87 projections**.
The suite embeds the **entire historical snapshot**, including all 1,031
baseline projections plus per-reference additions. Each reference snapshot is
verified against its own recorded count and hash; standalone checkouts retain
all six references' coverage even without sibling worktrees or PR4's git object.
The suite also explicitly tests snapshot-only reconstruction and the new rules'
absence from that union. Available live references must contain their snapshot
coverage and may add more exclusions. An explicitly configured missing reference
fails. `YASA_REQUIRE_ALL_REFERENCES=1` requires all six live references.

Default sibling paths are `worktrees/baseline`, `worktrees-wave12/pr29`,
`worktrees-wave14/pr36`, `worktrees-wave16/pr43` and `worktrees-wave18/pr51`,
relative to the track root. Optional checkout-root overrides are
`YASA_BASELINE_ROOT`, `YASA_PR4_ROOT`, `YASA_PR29_ROOT`, `YASA_PR36_ROOT`,
`YASA_PR43_ROOT` and `YASA_PR51_ROOT`. PR4 uses commit `1ca2046` when no override
is supplied. Audit artifacts record whether each reference was read live or
reconstructed, its count, inventory hash and live content hash.

## Scope and contextual sanitizer semantics

Raw SARIF retains both unmitigated and mitigated flow records. A matching
sanitizer appears in the JSON-encoded `matchedSanitizerTags` field. Consumers
must inspect those tags; an annotated finding is not removed from the report.
All twelve sanitizers use `FunctionCallSanitizer` with
`SANITIZER.FILTER_BY_FUNCTIONCALL`. Each language's three sanitizer IDs are
referenced only by its expression-parsing or HTML sink. Wrong-context use and
ignoring a sanitizer's return leave unmitigated records. Calls with a custom
Python entity mapping or an extra JS argument deliberately receive no tag.
The JS arity check is conservative even if the callee ignores extra arguments.

- **Go:** sources model fasthttp query arguments, cookie values and the final URI
  path segment using the conventional receiver spellings `args`, `header` and
  `uri`. This base does not retain usable declared receiver types for these
  external instances at return-source matching, so these rules use supported
  dotted call signatures. They do not claim receiver-name independence.
  `QuoteToGraphic` constructs a complete Go string literal; `QuoteRune` and
  `QuoteRuneToASCII` construct complete rune literals. Their context is only
  the source argument (index 2) of `parser.ParseExprFrom`. Rune fixtures decode
  one Unicode character with `utf8.DecodeRuneInString` before quoting it.
  These transforms do not validate paths, redirect destinations or addresses.
  Parsing an expression is a review boundary rather than proof of execution.
  `net.Listen` checks the bind address, `http.Redirect` the target URL, and
  `regexp.MatchString` the pattern. Go regexp uses a linear-time engine; this
  review label does not assert catastrophic backtracking.
- **Python:** `request.get_body_argument` and `request.get_query_argument`
  represent Tornado handler access, while `request.get_header` represents Bottle
  request access. The configured variable must be named `request`; no callback
  discovery or framework installation is added. MarkupSafe's `Markup.escape`
  and SAX `quoteattr` escape markup delimiters; `quoteattr` also supplies its own
  surrounding quotes. Django `json_script` returns a safe JSON script element.
  Their context is a complete HTML fragment passed to Starlette `HTMLResponse`,
  with ordinary untrusted string input and default one-argument behavior.
  MarkupSafe objects with custom `__html__` or pretrusted content are outside
  that assumption. HTML encoding does not validate filesystem paths. Both
  `shutil.copyfile` paths are selected; only URL argument 1 is selected for
  `requests.request`. XML file parsing and regex compilation are conservative
  review boundaries whose risk depends on downstream use and parser policy.
- **Java:** the sources target Jakarta Servlet request getters. Spring decimal
  and hexadecimal HTML escaping and Unbescape HTML5 escaping apply only to
  `ResponseEntity.BodyBuilder.body` when the application emits an HTML response.
  The test imports `ResponseEntity.BodyBuilder` directly so the production type
  resolver sees the complete nested type. The pack cannot infer HTTP content
  type, arbitrary templating contexts or every overload. The `exchange` and
  `postForObject` rules select the URL rather than the request entity; file
  operations select the `Path`, and `lookupLink` is a naming-lookup review point.
- **JS/TS:** the three field sources model AWS API Gateway HTTP API payload 2.0
  events named `event`. Both file arguments are selected for copy and rename;
  request body argument 1 of `axios.put` is not a destination. `entities.encodeXML`,
  `entities.encodeHTML` and `he.escape` apply only to an HTML fragment passed as
  argument 1 to H3 **v1** `send`, assuming HTML content type and ordinary string
  input. H3 v2's response API and automatic escaping are different and are not
  claimed by this rule. HTML escaping does not validate file paths or URLs.

The API assumptions are grounded in primary documentation:
[fasthttp](https://pkg.go.dev/github.com/valyala/fasthttp),
[Go strconv](https://pkg.go.dev/strconv),
[Go regexp](https://pkg.go.dev/regexp),
[Tornado request handlers](https://www.tornadoweb.org/en/stable/web.html),
[Bottle requests](https://bottlepy.org/docs/stable/api.html#bottle.BaseRequest.get_header),
[MarkupSafe](https://markupsafe.palletsprojects.com/en/stable/escaping/),
[SAX quoting](https://docs.python.org/3/library/xml.sax.utils.html),
[Django json_script](https://docs.djangoproject.com/en/6.0/ref/utils/#django.utils.html.json_script),
[Spring HtmlUtils](https://docs.spring.io/spring-framework/docs/current/javadoc-api/org/springframework/web/util/HtmlUtils.html),
[Unbescape](https://www.unbescape.org/usingunbescape.html),
[AWS HTTP API events](https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-develop-integrations-lambda.html),
[entities](https://github.com/fb55/entities),
[he](https://github.com/mathiasbynens/he), and
[H3 v1 responses](https://v1.h3.dev/utils/response).

## Exact CLI examples

From the repository root, export `PROJECT` as the existing directory to analyze
and `SDK` as the installed YASA-UAST SDK directory containing `uast4go/uast4go`
and `uast4py/uast4py`. Linux executable paths may also be passed directly as
`--uastSDKPath`. Use Linux or WSL for the released Go/Python parser binaries.
Install the repository's dependencies before running these commands.

Create isolated CLI configurations so default packs cannot contribute findings:

```bash
node <<'NODE'
const fs = require('fs');
fs.mkdirSync('logs/ext5-cli', { recursive: true });
for (const [language, analyzer, checker] of [
  ['go', 'GoAnalyzer', 'taint_flow_go_input'],
  ['python', 'PythonAnalyzer', 'taint_flow_python_input'],
  ['java', 'JavaAnalyzer', 'taint_flow_java_input'],
  ['javascript', 'JavaScriptAnalyzer', 'taint_flow_js_input'],
]) {
  fs.writeFileSync(`logs/ext5-cli/${language}.json`, JSON.stringify({
    language, analyzer, checkerIds: [checker, 'sanitizer'], checkerPackIds: [],
    loadDefaultRule: false, loadExternalRule: true, workerCount: 1,
    loadContextEnvironment: false, saveContextEnvironment: false,
    miniSaveContextEnvironment: false, logLevel: 'error',
    logDir: `logs/ext5-cli/${language}-logs/yasa`,
  }));
}
NODE
node --require tsx/cjs src/main.ts --configFilePath logs/ext5-cli/go.json --ruleConfigFile resource/example-rule-config/rule_config_go_cloudnative_ext5.json --uastSDKPath "$SDK" --report logs/ext5-cli/go-report "$PROJECT"
node --require tsx/cjs src/main.ts --configFilePath logs/ext5-cli/python.json --ruleConfigFile resource/example-rule-config/rule_config_python_cloudnative_ext5.json --uastSDKPath "$SDK" --report logs/ext5-cli/python-report "$PROJECT"
node --require tsx/cjs src/main.ts --configFilePath logs/ext5-cli/java.json --ruleConfigFile resource/example-rule-config/rule_config_java_cloudnative_ext5.json --report logs/ext5-cli/java-report "$PROJECT"
node --require tsx/cjs src/main.ts --configFilePath logs/ext5-cli/javascript.json --ruleConfigFile resource/example-rule-config/rule_config_js_cloudnative_ext5.json --report logs/ext5-cli/javascript-report "$PROJECT"
```

These commands use the target project's discovered entrypoints. The regression
suite additionally pins each generated case with `ONLY_CUSTOM` entrypoints for
Python, Java and JS/TS. JavaScript uses relative filenames, Python filenames
start with `/`, and Java uses the class's full package name. This base's Go
checker returns before collecting custom entrypoints in `ONLY_CUSTOM`, so the
suite uses the real `SELF_COLLECT` main collector. It verifies both registered
main entries and expects exactly two independent findings per positive Go case.

Go/Python scans invoke the real `uast4go` / `uast4py` binaries. Java uses the
production `@ant-yasa/uast-parser-java-js` parser; JS and TS use the production
JavaScriptAnalyzer parser pipeline. The JS matrix mixes `.js` and `.ts` files
in all three scans. No hand-built UAST, parser stubs, fabricated SARIF or skipped
parser gates are used. Missing SDKs or dropped entrypoints fail the suite.

## Regression commands and measured results

```bash
npx tsc --noEmit
npx tsc -p tsconfig.change-impact.json --noEmit
npx mocha --require tsx/cjs test/rules-basic-handler/test-extended-framework-ruleconfigs-batch5.ts
npx prettier --check resource/example-rule-config/rule_config_go_cloudnative_ext5.json resource/example-rule-config/rule_config_python_cloudnative_ext5.json resource/example-rule-config/rule_config_java_cloudnative_ext5.json resource/example-rule-config/rule_config_js_cloudnative_ext5.json test/rules-basic-handler/test-extended-framework-ruleconfigs-batch5.ts docs/guide/extended-security-ruleconfigs-batch5.md
git diff --check
```

Set `YASA_UAST_SDK_PATH` or both `YASA_UAST4GO` and `YASA_UAST4PY` for parser
selection. To split operating systems, use Mocha grep
`batch 5 (?!go real analyzer|python real analyzer)` on Windows and
`batch 5 (go|python) real analyzer` under WSL. The following equivalent
programmatic Mocha invocation was used for the recorded measurements and avoids
dependence on the installed Mocha CLI's Node-version compatibility:

```bash
node --require tsx/cjs -e 'const M=require("mocha");const m=new M({reporter:"json",timeout:780000,grep:new RegExp(process.env.YASA_EXT5_GREP||".*")});m.addFile("test/rules-basic-handler/test-extended-framework-ruleconfigs-batch5.ts");m.loadFiles();m.run(n=>{process.exitCode=n?1:0})'
```

PowerShell can use `npx.cmd` when its script execution policy blocks `npx.ps1`.
For split validation, set `YASA_EXT5_GREP` to the corresponding pattern. Native
Linux Node and esbuild are required in WSL. Validation used a temporary Windows
`node_modules` junction and an isolated tmpfs runtime under the worktree's ignored
artifact directory. SHA-256 comparisons verified every copied PR55 source,
configuration and test input. WSL also read all six references live, using root
overrides and the shared repository's existing PR4 object. It exported its
reports before the temporary runtime ended.

On **2026-12-28**, Windows Node **26.13.1** and WSL Node **22.14.0** measured:

| Runtime                                                          | Passing Mocha tests | Failures | Pending | Elapsed seconds |
| ---------------------------------------------------------------- | ------------------: | -------: | ------: | --------------: |
| Windows: schema, six-reference audit, loader, Java and JS/TS CLI |                 255 |        0 |       0 |         110.971 |
| WSL: Go and Python CLI                                           |                  68 |        0 |       0 |          44.993 |

Every language ran three independent CLI scans: production, sources removed,
and sanitizers removed. Each scan requires a completed diagnostics summary and
the exact entrypoint count. Finding-bearing runs require SARIF **2.1.0**, exact
per-case result counts, exact sink rules and attributes, positive source/sink
locations and real trace snippets. In this engine a zero-finding run may omit
`report.sarif`; the completed summary must still report zero findings.

| Language   | Fixture cases | Production findings | Sources removed | Sanitizers removed | Clean controls |
| ---------- | ------------: | ------------------: | --------------: | -----------------: | -------------: |
| go         |            32 |                  42 |               0 |                 42 |             11 |
| python     |            34 |                  23 |               0 |                 23 |             11 |
| java       |            32 |                  21 |               0 |                 21 |             11 |
| javascript |            35 |                  24 |               0 |                 24 |             11 |

All 44 clean cases produce zero findings with and without sanitizers. Controls
include constant sink arguments, reassigned constants and unselected arguments.
Each sanitizer is tested in its intended context, a wrong context and with its
return ignored. Additional cases check Python copy destinations/custom entity
maps and JS copy/rename destinations/extra arguments. Source removal
eliminates every flow. Sanitizer removal preserves findings but removes every
mitigation tag. These are finite regression controls, not a field false-positive
rate estimate.

Both required TypeScript checks passed. A separate strict test-file TypeScript
check also passed. Prettier `--check` on all six additions and `git diff --check`
passed. The portable snapshot and live audits report zero PR55 collisions.

All configurations, fixtures, transcripts, JSON test results, deduplication
hashes, input hashes and raw SARIF are kept in gitignored
`logs/pr55-validation-artifacts/`. The temporary root `node_modules` junction and
`report/` are removed before commit. Only the four packs, test suite and this
guide enter the six-file patch.
