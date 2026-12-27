# Extended security RuleConfigs, batch 3

These four opt-in packs add **60 distinct rules** through the existing
`RulesBasicHandler` contract. They add no checker registrations or engine changes.
Each source, sink or sanitizer definition counts once; argument positions, type
variants and fixture repetitions do not increase the rule count.

| File under `resource/example-rule-config/`       | Sources |  Sinks | Sanitizers |  Total |
| ------------------------------------------------ | ------: | -----: | ---------: | -----: |
| `rule_config_go_cloud_security_ext3.json`        |       4 |      9 |          3 |     16 |
| `rule_config_python_cloud_security_ext3.json`    |       3 |      9 |          3 |     15 |
| `rule_config_java_enterprise_security_ext3.json` |       3 |      9 |          3 |     15 |
| `rule_config_js_cloud_security_ext3.json`        |       3 |      8 |          3 |     14 |
| **Total**                                        |  **13** | **35** |     **12** | **60** |

## Sources and matching scope

Go return sources are `http.Request.PathValue`, Echo v4 `Context.QueryParam`,
and Fiber v2 `Ctx.Queries` and `Ctx.GetReqHeaders`. The configured receiver types
are `*http.Request`, `echo.Context` and `*fiber.Ctx`. `PathValue` requires Go 1.22
or later. Existing Gin sources already cover the proposed Gin input methods;
none is counted again in this batch. See the
[Go request API](https://pkg.go.dev/net/http#Request.PathValue),
[Echo v4 context API](https://pkg.go.dev/github.com/labstack/echo/v4#Context) and
[Fiber v2 context API](https://pkg.go.dev/github.com/gofiber/fiber/v2#Ctx.GetReqHeaders).

Python return sources are Django-style `request.META.get` and
`request.COOKIES.get`, plus aiohttp `request.match_info.get`. These are receiver
paths rather than framework type checks. They mark dictionary accessor returns;
this engine's generic Python checker does not introduce these nested field
sources from `TaintSource` alone. Direct dictionary indexing is outside the pack.
Refer to the
[Django request contract](https://docs.djangoproject.com/en/5.2/ref/request-response/)
and [aiohttp request API](https://docs.aiohttp.org/en/stable/web_reference.html#aiohttp.web.Request.match_info).

Java return sources are `HttpServletRequest.getPathInfo`,
`HttpServletRequest.getCookies` and JAX-WS `WebServiceContext.getMessageContext`.
They use the `javax.servlet.http.HttpServletRequest` and
`javax.xml.ws.WebServiceContext` receiver types. Cookie contents and the HTTP
query-string entry of the message context are exercised. Marking the complete
message-context return is conservative: that map can also contain trusted
metadata. Jakarta namespace variants require separate application rules.

JavaScript/TypeScript field sources are Hapi `request.payload`, GraphQL resolver
`args.input` (also usable with NestJS GraphQL), and WebSocket `MessageEvent.data`
through `event.data`. The source receiver names must match the application.
`ws.on('message', listener)` is registration and returns an emitter; its return
value is not modeled as message data. This pack does not claim Node `ws` listener
parameter collection or NestJS decorator discovery. See
[Hapi request payloads](https://hapi.dev/tutorials/en_US/routing/),
[GraphQL resolver arguments](https://graphql.org/learn/execution/) and the
[WebSocket message-event specification](https://websockets.spec.whatwg.org/#feedback-from-the-protocol).

## Sinks and selected arguments

Positions below are zero-based explicit arguments; the receiver is excluded.
All other arguments remain unselected.

| Language | API                                                        | Positions | Review boundary                                 |
| -------- | ---------------------------------------------------------- | --------- | ----------------------------------------------- |
| Go       | `os.WriteFile`, `os.Open`, `os.MkdirAll`                   | 0         | Filesystem path                                 |
| Go       | `text/template.Template.Parse`                             | 0         | Template source                                 |
| Go       | `net.Dialer.DialContext`                                   | 2         | Network address after context and network       |
| Go       | `http.NewRequestWithContext`                               | 2         | URL after context and method                    |
| Go       | `os.Symlink`                                               | 0, 1      | Link target and new link path                   |
| Go       | `echo.Context.HTMLBlob`                                    | 1         | HTML response bytes after status                |
| Go       | `regexp.Compile`                                           | 0         | Attacker-selected regex semantics               |
| Python   | `aiohttp.ClientSession.get`                                | 0         | Request URL                                     |
| Python   | `lxml.etree.fromstring`, `xml.dom.minidom.parseString`     | 0         | XML parser input                                |
| Python   | `tarfile.TarFile.extractall`, `zipfile.ZipFile.extractall` | 0         | Extraction destination                          |
| Python   | `shutil.rmtree`                                            | 0         | Removal path                                    |
| Python   | `importlib.import_module`                                  | 0         | Module name                                     |
| Python   | `django.utils.safestring.mark_safe`                        | 0         | Trusted HTML boundary                           |
| Python   | `mako.template.Template`                                   | 0         | Template source                                 |
| Java     | `Files.delete`, `Files.readString`                         | 0         | Filesystem path                                 |
| Java     | `ClassLoader.loadClass`                                    | 0         | Class name                                      |
| Java     | `RestTemplate.getForEntity`                                | 0         | Request URL                                     |
| Java     | `InitialContext.lookup`                                    | 0         | Naming lookup                                   |
| Java     | `DirContext.search`                                        | 1         | LDAP search filter after base DN                |
| Java     | `Method.invoke`                                            | 1         | Reflective method arguments after target object |
| Java     | `VelocityEngine.mergeTemplate`                             | 0         | Template resource name                          |
| Java     | `JspWriter.append`                                         | 0         | HTML body text                                  |
| JS/TS    | `fs.promises.writeFile`, `fs.promises.unlink`              | 0         | Filesystem path                                 |
| JS/TS    | `axios.request`                                            | 0         | Request configuration, including URL            |
| JS/TS    | `pug.render`, `lodash.template`                            | 0         | Template source                                 |
| JS/TS    | `child_process.execFileSync`                               | 0         | Executable selection                            |
| JS/TS    | `mssql.Request.batch`                                      | 0         | SQL batch                                       |
| JS/TS    | `reply.send`                                               | 0         | Fastify response with HTML content type         |

Java rules constrain receiver types. Go rules use the package or receiver type
spelling expected by its existing matcher. Python and JS use the syntactic
paths in the files; the regression fixtures also exercise constructor chains
such as `ClientSession().get`, `TarFile(...).extractall`, and
`new mssql.Request().batch`. Arbitrary aliases, inherited receiver types,
Python keyword-only calls and overloads beyond the tested shapes are not
guaranteed. Application rules may extend these selectors without counting the
same API identity again.

Several sinks are conservative review boundaries. Request construction does
not itself send a request. XML safety depends on parser configuration and
library versions. Extraction rules check the destination argument, not archive
member names or Zip Slip. Go's regex engine does not imply catastrophic
backtracking. Class/module selection, naming lookups and reflective arguments
do not establish remote code execution. `execFileSync` defaults to direct
process execution: controlling its executable is distinct from shell-string
injection. The Axios rule conservatively sees the whole options object and may
also flag tainted non-URL fields. HTML response rules require HTML output;
content-type inference is outside these packs. Framework packages and these
operations are never executed by the tests.

## Contextual sanitizers

All sanitizer definitions annotate the **returned value**. They leave the
original input tainted. A sanitizer is considered only by sinks naming its ID.

| ID after `ext3.`    | API                                 | Associated sink and supported context                 |
| ------------------- | ----------------------------------- | ----------------------------------------------------- |
| `go.html`           | `html.EscapeString`                 | `HTMLBlob`: HTML body text                            |
| `go.template-html`  | `text/template.HTMLEscapeString`    | `HTMLBlob`: HTML body text                            |
| `go.regex`          | `regexp.QuoteMeta`                  | `regexp.Compile`: literal pattern text                |
| `python.html`       | `django.utils.html.escape`          | `mark_safe`: HTML body text                           |
| `python.bleach`     | `bleach.clean`                      | `mark_safe`: HTML fragment with default policy        |
| `python.xml-text`   | `xml.sax.saxutils.escape`           | `mark_safe`: HTML body text                           |
| `java.ldap`         | `LdapEncoder.filterEncode`          | `DirContext.search`: value inside a fixed LDAP filter |
| `java.html-content` | `Encode.forHtmlContent`             | `JspWriter.append`: HTML body text                    |
| `java.html4`        | `StringEscapeUtils.escapeHtml4`     | `JspWriter.append`: HTML body text                    |
| `js.sanitize-html`  | `sanitizeHtml` from `sanitize-html` | `reply.send`: HTML fragment with default policy       |
| `js.xss`            | `xss` from `xss`                    | `reply.send`: HTML fragment with default policy       |
| `js.entities`       | `entities.escapeText`               | `reply.send`: HTML body text                          |

Python and JS sanitizer rules require exactly one explicit argument, excluding
unmodeled custom policies. Tests retain unmitigated findings when a second
policy argument is supplied to Bleach or `sanitizeHtml`. This arity constraint
does not validate monkey patches, global library configuration, package versions
or import authenticity.

HTML text escaping does not sanitize template source, JavaScript, CSS, arbitrary
attributes or URLs. LDAP value escaping assumes the surrounding filter syntax
is fixed. Regex escaping changes a pattern to match literal input, without
making it safe for other sinks. The tests verify wrong-context and ignored-return
controls. Relevant contracts include
[Go regex quoting](https://pkg.go.dev/regexp#QuoteMeta),
[Bleach HTML fragments](https://bleach.readthedocs.io/en/latest/clean.html),
[Spring LDAP value encoding](https://docs.spring.io/spring-ldap/docs/current/api/org/springframework/ldap/support/LdapEncoder.html),
[OWASP Java Encoder](https://owasp.org/www-project-java-encoder/),
[sanitize-html](https://github.com/apostrophecms/sanitize-html),
[js-xss](https://github.com/leizongmin/js-xss) and
[entities text escaping](https://github.com/fb55/entities/blob/main/src/escape.ts).

YASA keeps annotated findings in raw SARIF. To inspect only unmitigated records:

```js
const unmitigated = sarif.runs
  .flatMap((run) => run.results ?? [])
  .filter((result) => JSON.parse(result.matchedSanitizerTags || '[]').length === 0)
```

The zero-finding controls are constants, unselected arguments and the
`defusedxml.ElementTree.fromstring` alternative. A hardened parser is not
declared a universal sanitizer for values subsequently used elsewhere.

## Deduplication audit and substitutions

Identity is `(kind, fsig)`, falling back to `(source, path)` for field sources,
globally across languages. Receiver types, argument indices and checker IDs do
not create distinct identities. Every JSON example configuration in the four
reference collections was read, including all 12 files at PR4 commit `1ca2046`.

| Reference                               | JSON files | Identity-bearing entries | Distinct identities |
| --------------------------------------- | ---------: | -----------------------: | ------------------: |
| Baseline `eb812a9`                      |         11 |                    1,350 |                 676 |
| PR4 `1ca2046`                           |         12 |                    1,377 |                 689 |
| PR29 `96f1544`                          |         14 |                    1,407 |                 700 |
| PR36 `cfba1ef`                          |         15 |                    1,410 |                 736 |
| Historical union                        |            |                          |             **769** |
| PR43 additions                          |          4 |                       60 |              **60** |
| PR43 intersection with historical union |            |                          |               **0** |

Existing historical collections overlap with one another. This batch introduces
no further overlap and does not rewrite those collections. For reproducibility,
SHA-256 below hashes sorted unique identity strings joined with `\n`, followed
by one final `\n`:

```text
baseline ab032f8e8f2ea2f7503fe7406e48ac4bb3698fea1b124dbf9027182ee8770b66
PR4     34427e9c3a85e57a738e41687f0347d09d7c46c82100d604b383cbcbf765cb8b
PR29    577a51ec9a3f53115b70bf1a516b28bcfb0e3c3df0a3805df1375260aa2ba6c3
PR36    8af4e147c6fcb8d739d6f02c16fba97a54265eed5b2af1ead45abcf4032bab7a
```

The suite embeds all **133** unique identities from the eight historical
extension files for portable checks. It also reads every other example JSON in
the checkout and every JSON in available baseline/PR4/PR29/PR36 worktrees.
`YASA_BASELINE_ROOT`, `YASA_PR4_ROOT`, `YASA_PR29_ROOT` and `YASA_PR36_ROOT`
override those locations. Explicit missing directories fail; available live
extension inventories must agree with the embedded snapshot.

| Proposed surface already covered or unsuitable                                                        | Addition used instead                                                                                                             |
| ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| Existing Gin readers, Go `HTML`, `http.Get`, `CommandContext`, `ExecContext`, `Raw`, `Join`           | `PathValue`, Echo/Fiber readers, `Parse`, `DialContext`, `NewRequestWithContext`, `HTMLBlob`, filesystem operations and `Compile` |
| Python `request.body`, `os.remove`; broad cross-language `body`/cookie inputs                         | `request.META.get`, `request.COOKIES.get`, `request.match_info.get`, `shutil.rmtree` and the remaining new Python APIs            |
| `ElementTree.fromstring` as unconditional XML vulnerability; `defusedxml` as a universal sanitizer    | Explicit XML review boundaries, a clean `defusedxml` alternative and HTML-specific sanitizers                                     |
| Java `write`, `forName`, `evaluate`, `getForObject`, `htmlEscape`                                     | `readString`, `loadClass`, `getForEntity`, LDAP `search`, `mergeTemplate`, `append`, and the three contextual encoders            |
| JS `fetch`, `ejs.render`, `sequelize.query`, `path.basename`                                          | `axios.request`, `pug.render`, `lodash.template`, `mssql.Request.batch`, `reply.send`, and HTML sanitizers                        |
| Node `ws.on` return used as inbound message data                                                      | Actual WebSocket `event.data` field source with explicit listener-collection limits                                               |
| Basename extraction, URL-component escaping or integer/UUID parsing treated as universal sanitization | Context-specific HTML, LDAP and regex transformations only                                                                        |

The usual `escape-html` import name `escapeHtml` also collides with an existing
sanitizer identity. The pack uses `entities.escapeText` as a distinct HTML text
API.

## Usage and verification

Run from the repository root with its dependencies installed. Generic analyzers
need application entrypoints. Add the relevant entrypoints to an application-owned
copy of one pack; the regression suite demonstrates the supported schema.

```sh
node --require tsx/cjs src/main.ts \
  --configFilePath application-cli.json \
  --ruleConfigFile application-rules.json \
  --entrypointMode ONLY_CUSTOM --report report/application path/to/project
```

The CLI config selects `JavaAnalyzer`, `JavaScriptAnalyzer`, `PythonAnalyzer`
or `GoAnalyzer`, the pack's checker ID, and the `sanitizer` checker. The suite
uses `loadDefaultRule: false` and `loadExternalRule: true` to isolate each new
pack. For production, merge desired pack objects into one application-owned
JSON array and select the appropriate checker IDs. Python also needs the real
YASA-UAST `uast4py` binary on Linux/macOS; set `YASA_UAST_SDK_PATH` to its file
or SDK directory. `install_deps.sh` documents the official release assets.

Use Node 26 and programmatic Mocha. On a supported Linux host with the parser:

```sh
export YASA_UAST_SDK_PATH="$PWD/deps"
node --require tsx/cjs - <<'NODE'
const Mocha = require('mocha')
const suite = new Mocha({ timeout: 480000, reporter: 'dot' })
suite.addFile('test/rules-basic-handler/test-extended-framework-ruleconfigs-batch3.ts')
suite.run((failures) => require('log4js').shutdown(() => {
  process.exitCode = failures ? 1 : 0
}))
NODE
node node_modules/typescript/bin/tsc --noEmit
node node_modules/typescript/bin/tsc -p tsconfig.change-impact.json
```

On Windows, run the same Mocha code through a PowerShell here-string piped into
`node --require tsx/cjs -`. Add
`suite.grep(/ batch 3 python /).invert()` before `suite.run` for non-Python cases;
run the Python subset with `suite.grep(/ batch 3 python /)` under WSL Ubuntu
using Linux Node and `uast4py`. Missing parser prerequisites fail the Python
gate; they are never silently skipped or replaced with mock data.

Temporary projects, CLI logs, parser outputs and SARIF stay under unique
`report/ext3-*` directories. Each CLI run is a separate process, must report
the exact nonzero entrypoint count, and is checked for parser errors or missing
entrypoints. Each production run loads the source/sink/sanitizer definitions
unchanged and adds only entrypoints. A second run removes sources and must
finish with zero findings. Empty SARIF is accepted only for that completed
source-removal control. `YASA_KEEP_EXT3_REPORTS=1` retains artifacts for review.
The suite restores loader, configuration, sanitizer cache and matcher counters.

Go has real loader, typed source introduction, argument-selector, sink-matcher
and sanitizer return-annotation tests using hand-built UAST values. These tests
do not claim Go parser, analyzer CLI or Go SARIF coverage. Java, JS, TS and
Python use the real analyzer CLI and SARIF. The fixtures are inert source text,
not compiled or executed framework programs. Clean fixtures establish zero
false positives for those controls, not a general production false-positive rate.

Verified on Node **26.13.1**: **384 passing cases**, comprising **289**
non-Python/global cases on Windows and **95** Python cases under WSL Ubuntu
with the official YASA-UAST **v0.2.22** parser. Both TypeScript project gates,
a separate strict test-file typecheck, Prettier on all six additions and
whitespace checks passed.

| CLI language | Production SARIF records | Sanitizer-annotated records | Clean constant/safe/unselected fixtures |
| ------------ | -----------------------: | --------------------------: | --------------------------------------: |
| Python       |                       22 |                           3 |                                      10 |
| Java         |                       21 |                           3 |                                      10 |
| JavaScript   |                       21 |                           3 |                                       9 |
| TypeScript   |                       21 |                           3 |                                       9 |
| **Total**    |                   **85** |                      **12** |                                  **38** |

All four additional source-removal scans completed with the expected nonzero
entrypoint counts and **zero findings**. Go's three sanitizer return annotations
are verified separately through the production matcher and tag implementation;
they are not included in the CLI/SARIF totals above.
