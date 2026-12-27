# Extended security RuleConfigs, batch 2

These four opt-in packs add **60 distinct rules** using the existing
`RulesBasicHandler` contract. They require no checker registration or engine
changes. Counts include individual source, sink and sanitizer entries, rather
than checker IDs, fixture variations or argument selections.

| Pack under `resource/example-rule-config/`  | Sources |  Sinks | Sanitizers |  Total |
| ------------------------------------------- | ------: | -----: | ---------: | -----: |
| `rule_config_python_web_security_ext2.json` |       4 |     10 |          4 |     18 |
| `rule_config_java_cloud_security_ext2.json` |       3 |      8 |          3 |     14 |
| `rule_config_js_modern_security_ext2.json`  |       4 |      7 |          3 |     14 |
| `rule_config_php_modern_security_ext2.json` |       4 |      8 |          2 |     14 |
| **Total**                                   |  **15** | **33** |     **12** | **60** |

## Rules and matching scope

Python sources cover `request.query_params.get`, `request.headers.get`,
`request.get_data` and `request.get_signed_cookie`, representing
FastAPI/Starlette, Flask and Django request access. A signed cookie remains
untrusted for SQL, templates and other output contexts. These are syntactic
receiver paths: applications using another receiver name need corresponding
local rules.

Python sinks cover `jinja2.Template`, `sqlalchemy.text`, `yaml.unsafe_load`,
`pickle.load`, `subprocess.check_output`, `subprocess.getoutput`,
`flask.render_template_string`, `httpx.get`, `flask.make_response` and
`re.compile`. Each selects argument 0. `pickle.load` consumes a file-like object;
the fixture wraps request bytes in `io.BytesIO`. Shell command findings assume
shell execution; the `check_output` fixture explicitly uses `shell=True`.

Java sources are `ServerHttpRequest.getHeaders`, Netty `HttpRequest.uri` and
GraphQL `DataFetchingEnvironment.getArgument`. Receiver types distinguish these
from unrelated methods. Sinks are OkHttp `Request.Builder.url`, WebClient
`UriSpec.uri`, Hibernate `Session.createNativeQuery`, SnakeYAML `Yaml.loadAs`,
Groovy `GroovyShell.evaluate`, JSP `JspWriter.println`, `Pattern.compile` and
`HttpServletResponse.setHeader`. `setHeader` selects argument 1, the header value;
the other sinks select argument 0. The JSP type is the `javax.servlet.jsp`
namespace and the response type is `jakarta.servlet.http`; projects using other
namespaces need their own type variants.

JavaScript sources are NextRequest-style `request.nextUrl.searchParams` and
`request.cookies`, Fastify `request.raw.url`, and Koa `ctx.request.querystring`.
The generic checker matches receiver paths; it does not prove framework identity.
Sinks cover `prisma.$executeRawUnsafe`, `got.get`, `undici.request`,
`Handlebars.SafeString`, `knex.schema.raw`, `vm.compileFunction` and
`globalThis.RegExp`, all at argument 0. The fully qualified regex constructor
avoids this engine's broad package-name match on calls to `RegExp.escape`.
Unqualified `RegExp` calls are outside this rule. Constructor matching is
exercised with `new Handlebars.SafeString` and `new globalThis.RegExp` call sites.
Imports and receiver spellings follow the fixture
conventions; arbitrary aliases are not guaranteed.

PHP sources are Laravel facade `Request::header` and `Request::cookie`, plus
Symfony-style `$request->getContent` and `$request->getPayload` receiver paths.
The latter two source rules match the receiver spelling rather than proving
its type; this parser does not preserve all PHP parameter type hints. Sinks are Laravel
`DB::raw`, `DB::select` and query-builder `whereRaw`, Doctrine
`Connection::executeStatement`, Guzzle `Client::requestAsync`, Twig
`Environment::createTemplate`, `Blade::render`, and Symfony `Response::setContent`.
The Guzzle rule selects argument 1, the URI after the HTTP method; other sinks
select argument 0. PHP source configuration remains supported by this engine,
although the PHP checker emits a deprecation notice recommending self-collection.

Some APIs construct SQL, URLs or templates rather than execute them immediately.
They are conservative review boundaries. Regex rules identify control over a
pattern, without proving catastrophic backtracking. HTTP response and trusted
markup rules assume HTML output. SnakeYAML risk depends on the library version
and constructor configuration. These packs do not infer every library option,
response content type, downstream execution or exploitability.

## Sanitizer contexts

The sanitizer definitions annotate return values. Ignoring a returned escaped
value does not sanitize the original input. Associations are intentionally
limited to the following sink contexts.

| Sanitizer ID suffix after `ext2.` | Function              | Associated sink and context                                                        |
| --------------------------------- | --------------------- | ---------------------------------------------------------------------------------- |
| `python.shell-arg`                | `shlex.quote`         | `subprocess.getoutput`: one POSIX shell argument after a fixed command prefix      |
| `python.markupsafe`               | `markupsafe.escape`   | `flask.make_response`: HTML body text                                              |
| `python.html`                     | `html.escape`         | `flask.make_response`: HTML body text                                              |
| `python.regex`                    | `re.escape`           | `re.compile`: literal pattern text                                                 |
| `java.header`                     | `URLEncoder.encode`   | `setHeader`: encoded header value, preventing raw CR/LF; no SSRF or redirect claim |
| `java.html`                       | `Encode.forHtml`      | `JspWriter.println`: HTML body text                                                |
| `java.regex`                      | `Pattern.quote`       | `Pattern.compile`: literal pattern text                                            |
| `js.html`                         | `_.escape`            | `Handlebars.SafeString`: HTML body text                                            |
| `js.he`                           | `he.encode`           | `Handlebars.SafeString`: HTML body text                                            |
| `js.regex`                        | `RegExp.escape`       | `RegExp`: literal pattern text; requires a runtime providing this API              |
| `php.html`                        | Laravel `e`           | `Response::setContent`: HTML body text                                             |
| `php.laminas-html`                | `Escaper::escapeHtml` | `Response::setContent`: HTML body text with a matching character encoding          |

HTML body escaping does not protect JavaScript, CSS, arbitrary attributes or
template source. Shell quoting assumes POSIX shell semantics and no other
unquoted input. The pack cannot validate those surrounding conditions.
Relevant API contracts include [Python shell quoting](https://docs.python.org/3/library/shlex.html#shlex.quote),
[OWASP Java Encoder](https://owasp.org/www-project-java-encoder/) and
[Laminas HTML body escaping](https://docs.laminas.dev/laminas-escaper/escaping-html/).

YASA preserves sanitizer-annotated flows in raw SARIF. It does **not** delete
those records. A consumer that wants an unmitigated-only view can use:

```js
const unmitigated = sarif.runs
  .flatMap((run) => run.results ?? [])
  .filter((result) => {
    const tags = JSON.parse(result.matchedSanitizerTags || '[]')
    return tags.length === 0
  })
```

The tests separately require constants and the `yaml.safe_load` alternative to
produce no findings. They check that an associated sanitizer yields the exact
expected annotation, another sink context remains unmitigated, and an ignored
sanitizer return leaves the original flow unmitigated.

## Deduplication and deliberate substitutions

Identity is `(kind, fsig)`, falling back to `(source, path)` for field sources.
Receiver types, argument indices and checker IDs cannot turn a duplicate into
a new identity. The 60 additions have no duplicate identities within this
batch or against the inspected baseline, PR4 (`1ca2046`) and PR29 (`96f1544`)
example configurations. Those earlier collections already overlap with one
another; this batch adds zero further overlaps.

Previously covered APIs are not repeated: Python `Popen`, `os.popen`,
`yaml.load`, `pickle.loads`, `cursor.execute`, `requests.get`, `urlopen`, `eval`
and `exec`; Java `ScriptEngine.eval`; JS request query/body/params, Prisma
`$queryRawUnsafe`, `knex.raw`, VM run methods, DOMPurify, `validator.escape` and
`encodeURIComponent`; and PHP `Request::input/query`, `preg_replace`,
`unserialize`, `assert`, `htmlspecialchars`, `escapeshellarg`, `intval` and
`basename`. The rules above extend the remaining API surface instead.

MyBatis `${...}` is template syntax, and Jackson `enableDefaultTyping()` is a
configuration operation without an untrusted data argument. Neither is
represented as a fictitious function-call taint sink. `yaml.safe_load` is a
safer parsing API, not a universal sanitizer for values later passed to other
sinks, so it is tested as a safe alternative rather than counted as a sanitizer.

The suite embeds 73 unique PR4/PR29 identities for portable regression checks,
reads all other example configs in the checkout, and audits sibling PR4/PR29
worktrees when available. Set `YASA_PR4_ROOT` and `YASA_PR29_ROOT` to audit other
locations; `YASA_BASELINE_ROOT` selects another baseline checkout. An explicitly
supplied missing directory fails the test.

## Usage

Run from the repository root after installing the engine dependencies. Python
also requires the real `uast4py` parser provided by `install_deps.sh` on a
supported Linux/macOS host. The generic analyzers use their existing entrypoint
collectors. For applications without automatically discovered entrypoints, add
application-specific `entrypoints` to a local copy and use
`--entrypointMode ONLY_CUSTOM` where that language's custom registry supports
the selected function. PHP Service methods use the collector described below.

```sh
node --require tsx/cjs src/main.ts ./python-app --analyzer PythonAnalyzer --checkerIds taint_flow_python_input,sanitizer --ruleConfigFile resource/example-rule-config/rule_config_python_web_security_ext2.json --uastSDKPath ./deps --report ./report/ext2-python
node --require tsx/cjs src/main.ts ./java-app --analyzer JavaAnalyzer --checkerIds taint_flow_java_input,sanitizer --ruleConfigFile resource/example-rule-config/rule_config_java_cloud_security_ext2.json --report ./report/ext2-java
node --require tsx/cjs src/main.ts ./js-app --analyzer JavaScriptAnalyzer --checkerIds taint_flow_js_input,sanitizer --ruleConfigFile resource/example-rule-config/rule_config_js_modern_security_ext2.json --report ./report/ext2-js
node --require tsx/cjs src/main.ts ./php-app --analyzer PhpAnalyzer --checkerIds taint_flow_php_input,sanitizer --ruleConfigFile resource/example-rule-config/rule_config_php_modern_security_ext2.json --report ./report/ext2-php
```

One `--ruleConfigFile` selects one JSON array. To combine packs, concatenate
their top-level arrays into an application-owned file and select the relevant
checker IDs. No application framework packages need to execute for static
fixture analysis.

## Verification

The suite uses the production loader and checker merge path, verifies every
rule's exact supported shape and identity, and checks the engine's real argument
selector. Its CLI matrix covers all 15 sources, all 33 sinks, 33 constant-input
controls, all 12 sanitizers, 12 wrong-context controls, 12 ignored-return
controls, and the safe YAML alternative. Four additional CLI runs remove the
configured sources and must remain clean. Python, Java and JS entrypoints are
configured in temporary copies. Java uses its unique package/class and method
identity, with an empty optional file selector. PHP uses the real Service
collector with an unused parameter to satisfy its arity requirement; this
engine's custom PHP registry cannot resolve those method closures. The
source-removal control proves that the unused parameter and the default PHP
sources cannot produce these findings. Every CLI run must analyze the expected
number of entrypoints. Source, sink and sanitizer definitions are unchanged in
the production CLI runs. The snippets are analyzed, never executed.

For entirely clean control runs this engine may omit `report.sarif`. The suite
accepts that only after verifying a successful completed scan summary with the
expected nonzero entrypoint count and zero findings. Mixed production runs must
produce real SARIF, including no records for the constant/safe fixtures.

Use Node 26 and run Mocha programmatically:

```sh
export YASA_UAST_SDK_PATH="$PWD/deps"
node --require tsx/cjs -e 'const Mocha = require("mocha"); const suite = new Mocha({ timeout: 240000 }); suite.addFile("test/rules-basic-handler/test-extended-framework-ruleconfigs-batch2.ts"); suite.run(failures => require("log4js").shutdown(() => { process.exitCode = failures ? 1 : 0; }));'
node node_modules/typescript/bin/tsc --noEmit
node node_modules/typescript/bin/tsc -p tsconfig.change-impact.json
```

The suite creates unique temporary projects under `report/`, launches actual
`src/main.ts` processes, parses SARIF, and restores loader/configuration state.
No parser or analyzer is mocked, and missing Python prerequisites fail rather
than skip the gate. `YASA_KEEP_EXT2_REPORTS=1` retains logs and SARIF for debugging.

Verified on Node **26.13.1**: **202 passing** non-Python/global cases on Windows
and **87 passing** Python cases under WSL Ubuntu with the official YASA-UAST
**v0.2.22** parser, **289 passing cases in total**. Both TypeScript project
checks, a separate strict typecheck of this test file, and Prettier checks of
all six additions passed. Production SARIF contains 26 Python, 20 Java, 20 JS
and 18 PHP records, including respectively 4, 3, 3 and 2 correctly annotated
sanitized flows. All 34 constant/safe fixtures and all four source-removal
scans are clean. These are static analyzer regression results, not runtime
framework compatibility or exploitability proofs.
