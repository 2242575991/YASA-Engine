# Extended Python and Java security RuleConfigs, batch 10

This opt-in batch adds exactly 60 rules: Python and Java each have 6 return-value
sources, 18 argument-specific sinks and 6 contextual return-value sanitizers.
The patch contains exactly four added files: two packs, the regression suite and
this guide.

本批次新增 Python、Java 各 30 条规则，共 60 条；每种语言包含 6 个返回值污点源、
18 个指定参数污点汇和 6 个上下文返回值净化器。八组历史配置及当前目录均已审计，
所有新增规则在三种独立投影下均无重复。完整清单、实测数据和复现命令如下。

## Loading and matching

| Language | Pack                                                                  | Checker                   | Real analyzer                         |
| -------- | --------------------------------------------------------------------- | ------------------------- | ------------------------------------- |
| Python   | `resource/example-rule-config/rule_config_python_extended_ext10.json` | `taint_flow_python_input` | `PythonAnalyzer` with Linux `uast4py` |
| Java     | `resource/example-rule-config/rule_config_java_extended_ext10.json`   | `taint_flow_java_input`   | `JavaAnalyzer`                        |

Enable the `sanitizer` checker alongside the selected language checker to record
contextual tags. Each pack's `checkerIds` contains only its own language checker.
Sources use `scopeFile: "all"` and `scopeFunc: "all"`. Sink selectors are explicit,
zero-based argument positions.

Python rules match the written call signature. In the fixture contract, `request`
is a Falcon or Bottle request, `context` a gRPC server context, `ssh` a Paramiko
client, `connection` a Fabric connection, `pg` an asyncpg connection,
`mysql_cursor` an aiomysql cursor, `collection` a PyMongo collection,
`motor_collection` a Motor collection, and `tar` a TarFile. Receiver names and
import aliases in a target project may require local adaptation. The async
database rules model the invocation; fixture functions are parsed and analyzed,
and no fixture program, framework, database, command or network request is run.

Java matches fully qualified receiver types. Fixtures explicitly import
`java.lang.String` and `java.lang.Object` for the base analyzer's resolution.
Every source and sink has a separate positive fixture, and each sink also has a
constant-input control.

These sink attributes are review categories. SQL/Querydsl/JDBI builders require
later execution; Apache fluent `Request.get` constructs a request for later
execution. MongoDB rules track query or command structure rather than declaring
ordinary scalar parameter binding unsafe. Jackson polymorphic behavior and
XStream type allowlists depend on application configuration. XSLT/XML structure,
module selection, archive/file paths and script-function selection need their
corresponding application context. This pack does not infer unsafe parser
defaults or a complete exploit from a matching call.

## Contextual return-value sanitizer contract

All twelve sanitizers use `FunctionCallSanitizer`,
`SANITIZER.FILTER_BY_FUNCTIONCALL`, `args: ["0"]` and `argNum: 1`. A sink must
explicitly list a sanitizer's ID before that tag can match. Tags apply to the
returned value; ignoring the return leaves the original input untagged.

Python's five text encoders link only to `bottle.HTTPResponse` for ordinary HTML
text content. They are not linked to command, SQL, path or XSLT sinks.
The sixth, `glob.escape`, links only to `glob.glob` for literal glob
metacharacters. It does not validate a path's directory boundary, remove traversal
components or establish authorization. HTML text encoding has no attribute,
JavaScript, CSS or URL-scheme guarantee in this pack.

Java's six encoders link only to `DocumentHelper.parseText` for text inserted
inside a fixed XML element. Attribute encoders also escape XML text delimiters,
so their returned values may be used in this narrower text context. These tags
do not authorize untrusted element names, DTDs or whole-document structure.
XML 1.1 escaping does not guarantee XML 1.0 character validity. Every XML-encoded
value sent to a SQL sink remains unmitigated.

Extra arguments and custom policies are outside the one-argument sanitizer
contract. Tests exercise NH3 keyword options, Beautiful Soup's second positional
option, ignored returns and a Java encoder with the same method spelling but a
different receiver type.

On this engine base, sanitized flows remain in SARIF and carry
`matchedSanitizerTags`. Production results include six tagged findings per
language. Removing sanitizers preserves finding counts and removes every tag;
the suite does not count tagged findings as suppressed.

The encoding contracts follow the upstream
[NH3 API](https://nh3.readthedocs.io/en/latest/#nh3.clean_text),
[Mako filter implementation](https://github.com/sqlalchemy/mako/blob/main/mako/filters.py),
[Beautiful Soup EntitySubstitution API](https://www.crummy.com/software/BeautifulSoup/bs4/doc/api/bs4.dammit.html),
[Python glob API](https://docs.python.org/3/library/glob.html#glob.escape),
[OWASP Java Encoder implementation](https://github.com/OWASP/owasp-java-encoder/blob/main/core/src/main/java/org/owasp/encoder/Encode.java),
[ESAPI Encoder contract](https://github.com/ESAPI/esapi-java-legacy/blob/develop/src/main/java/org/owasp/esapi/Encoder.java),
and [Apache Commons Text API](https://commons.apache.org/proper/commons-text/apidocs/org/apache/commons/text/StringEscapeUtils.html).

## Complete 60-rule inventory

`Return` introduces taint; `R <- 0` marks only the return value. Python's empty
receiver column means the full textual signature is used. Sanitizer IDs are
spelled in full.

### Python: 30 rules

| #   | Kind      | Receiver    | Signature                                       | Selection | Attribute / contextual ID                                                                                                                                         |
| --- | --------- | ----------- | ----------------------------------------------- | --------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| P01 | Source    | `(textual)` | `request.get_param`                             | Return    | external request data                                                                                                                                             |
| P02 | Source    | `(textual)` | `request.get_param_as_json`                     | Return    | external request data                                                                                                                                             |
| P03 | Source    | `(textual)` | `request.get_media`                             | Return    | external request data                                                                                                                                             |
| P04 | Source    | `(textual)` | `request.params.get`                            | Return    | external request data                                                                                                                                             |
| P05 | Source    | `(textual)` | `cherrypy.request.headers.get`                  | Return    | external request data                                                                                                                                             |
| P06 | Source    | `(textual)` | `context.invocation_metadata`                   | Return    | external request data                                                                                                                                             |
| P07 | Sink      | `(textual)` | `ssh.exec_command`                              | 0         | PythonSSHCommand                                                                                                                                                  |
| P08 | Sink      | `(textual)` | `connection.run`                                | 0         | PythonFabricCommand                                                                                                                                               |
| P09 | Sink      | `(textual)` | `connection.local`                              | 0         | PythonLocalCommand                                                                                                                                                |
| P10 | Sink      | `(textual)` | `pg.fetch`                                      | 0         | PythonSQLQuery                                                                                                                                                    |
| P11 | Sink      | `(textual)` | `pg.fetchrow`                                   | 0         | PythonSQLQuery                                                                                                                                                    |
| P12 | Sink      | `(textual)` | `mysql_cursor.executemany`                      | 0         | PythonSQLQuery                                                                                                                                                    |
| P13 | Sink      | `(textual)` | `collection.find`                               | 0         | PythonMongoQueryStructure                                                                                                                                         |
| P14 | Sink      | `(textual)` | `collection.aggregate`                          | 0         | PythonMongoPipeline                                                                                                                                               |
| P15 | Sink      | `(textual)` | `motor_collection.find_one`                     | 0         | PythonMongoQueryStructure                                                                                                                                         |
| P16 | Sink      | `(textual)` | `tar.extract`                                   | 1         | PythonArchiveDestination                                                                                                                                          |
| P17 | Sink      | `(textual)` | `shutil.unpack_archive`                         | 0, 1      | PythonArchivePath                                                                                                                                                 |
| P18 | Sink      | `(textual)` | `shutil.copy`                                   | 0, 1      | PythonFilePath                                                                                                                                                    |
| P19 | Sink      | `(textual)` | `shutil.chown`                                  | 0         | PythonFileOwnershipPath                                                                                                                                           |
| P20 | Sink      | `(textual)` | `importlib.machinery.SourceFileLoader`          | 1         | PythonModulePath                                                                                                                                                  |
| P21 | Sink      | `(textual)` | `importlib.util.spec_from_file_location`        | 1         | PythonModulePath                                                                                                                                                  |
| P22 | Sink      | `(textual)` | `lxml.etree.XSLT`                               | 0         | PythonXSLTStructure                                                                                                                                               |
| P23 | Sink      | `(textual)` | `bottle.HTTPResponse`                           | 0         | PythonHTMLTextFragment; IDs: ext10.python.nh3-text, ext10.python.mako-xml-text, ext10.python.mako-entities, ext10.python.bs4-html-text, ext10.python.bs4-xml-text |
| P24 | Sink      | `(textual)` | `glob.glob`                                     | 0         | PythonGlobPattern; IDs: ext10.python.glob-literal                                                                                                                 |
| P25 | Sanitizer | `(textual)` | `nh3.clean_text`                                | R <- 0    | ext10.python.nh3-text -> bottle.HTTPResponse                                                                                                                      |
| P26 | Sanitizer | `(textual)` | `mako.filters.xml_escape`                       | R <- 0    | ext10.python.mako-xml-text -> bottle.HTTPResponse                                                                                                                 |
| P27 | Sanitizer | `(textual)` | `mako.filters.html_entities_escape`             | R <- 0    | ext10.python.mako-entities -> bottle.HTTPResponse                                                                                                                 |
| P28 | Sanitizer | `(textual)` | `bs4.dammit.EntitySubstitution.substitute_html` | R <- 0    | ext10.python.bs4-html-text -> bottle.HTTPResponse                                                                                                                 |
| P29 | Sanitizer | `(textual)` | `bs4.dammit.EntitySubstitution.substitute_xml`  | R <- 0    | ext10.python.bs4-xml-text -> bottle.HTTPResponse                                                                                                                  |
| P30 | Sanitizer | `(textual)` | `glob.escape`                                   | R <- 0    | ext10.python.glob-literal -> glob.glob                                                                                                                            |

### Java: 30 rules

| #   | Kind      | Receiver                                              | Signature               | Selection | Attribute / contextual ID                                                                                                                                                                           |
| --- | --------- | ----------------------------------------------------- | ----------------------- | --------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| J01 | Source    | `io.vertx.core.http.HttpServerRequest`                | `getFormAttribute`      | Return    | external request data                                                                                                                                                                               |
| J02 | Source    | `io.undertow.server.HttpServerExchange`               | `getRelativePath`       | Return    | external request data                                                                                                                                                                               |
| J03 | Source    | `play.mvc.Http.Request`                               | `host`                  | Return    | external request data                                                                                                                                                                               |
| J04 | Source    | `org.glassfish.jersey.server.ContainerRequest`        | `readEntity`            | Return    | external request data                                                                                                                                                                               |
| J05 | Source    | `io.javalin.http.Context`                             | `formParam`             | Return    | external request data                                                                                                                                                                               |
| J06 | Source    | `org.restlet.Request`                                 | `getEntityAsText`       | Return    | external request data                                                                                                                                                                               |
| J07 | Sink      | `org.jooq.DSLContext`                                 | `fetchOne`              | 0         | JavaSQLQuery                                                                                                                                                                                        |
| J08 | Sink      | `org.jooq.DSLContext`                                 | `fetchValue`            | 0         | JavaSQLQuery                                                                                                                                                                                        |
| J09 | Sink      | `org.jooq.DSLContext`                                 | `resultQuery`           | 0         | JavaSQLQuery                                                                                                                                                                                        |
| J10 | Sink      | `org.jdbi.v3.core.Handle`                             | `createUpdate`          | 0         | JavaSQLQuery                                                                                                                                                                                        |
| J11 | Sink      | `org.jdbi.v3.core.Handle`                             | `createScript`          | 0         | JavaSQLScript                                                                                                                                                                                       |
| J12 | Sink      | `com.querydsl.core.types.dsl.Expressions`             | `stringTemplate`        | 0         | JavaSQLTemplate                                                                                                                                                                                     |
| J13 | Sink      | `com.querydsl.core.types.dsl.Expressions`             | `booleanTemplate`       | 0         | JavaSQLTemplate                                                                                                                                                                                     |
| J14 | Sink      | `org.springframework.data.mongodb.core.MongoTemplate` | `executeCommand`        | 0         | JavaMongoCommand                                                                                                                                                                                    |
| J15 | Sink      | `javax.script.Invocable`                              | `invokeFunction`        | 0         | JavaScriptFunctionSelection                                                                                                                                                                         |
| J16 | Sink      | `groovy.lang.GroovyShell`                             | `run`                   | 0         | JavaGroovyScript                                                                                                                                                                                    |
| J17 | Sink      | `groovy.util.Eval`                                    | `me`                    | 0         | JavaGroovyScript                                                                                                                                                                                    |
| J18 | Sink      | `ognl.Ognl`                                           | `getValue`              | 0         | JavaOGNLExpression                                                                                                                                                                                  |
| J19 | Sink      | `com.fasterxml.jackson.databind.ObjectMapper`         | `readValue`             | 0         | JavaJSONDeserializationReview                                                                                                                                                                       |
| J20 | Sink      | `com.thoughtworks.xstream.XStream`                    | `fromXML`               | 0         | JavaXMLDeserializationReview                                                                                                                                                                        |
| J21 | Sink      | `java.nio.file.Files`                                 | `readAllLines`          | 0         | JavaFileRead                                                                                                                                                                                        |
| J22 | Sink      | `java.nio.file.Files`                                 | `writeString`           | 0         | JavaFileWritePath                                                                                                                                                                                   |
| J23 | Sink      | `org.dom4j.DocumentHelper`                            | `parseText`             | 0         | JavaXMLTextStructure; IDs: ext10.java.esapi-xml-text, ext10.java.esapi-xml-attribute, ext10.java.owasp-xml-text, ext10.java.owasp-xml-attribute, ext10.java.commons-xml10, ext10.java.commons-xml11 |
| J24 | Sink      | `org.apache.hc.client5.http.fluent.Request`           | `get`                   | 0         | JavaSSRF                                                                                                                                                                                            |
| J25 | Sanitizer | `org.owasp.esapi.Encoder`                             | `encodeForXML`          | R <- 0    | ext10.java.esapi-xml-text -> parseText                                                                                                                                                              |
| J26 | Sanitizer | `org.owasp.esapi.Encoder`                             | `encodeForXMLAttribute` | R <- 0    | ext10.java.esapi-xml-attribute -> parseText                                                                                                                                                         |
| J27 | Sanitizer | `org.owasp.encoder.Encode`                            | `forXmlContent`         | R <- 0    | ext10.java.owasp-xml-text -> parseText                                                                                                                                                              |
| J28 | Sanitizer | `org.owasp.encoder.Encode`                            | `forXmlAttribute`       | R <- 0    | ext10.java.owasp-xml-attribute -> parseText                                                                                                                                                         |
| J29 | Sanitizer | `org.apache.commons.text.StringEscapeUtils`           | `escapeXml10`           | R <- 0    | ext10.java.commons-xml10 -> parseText                                                                                                                                                               |
| J30 | Sanitizer | `org.apache.commons.text.StringEscapeUtils`           | `escapeXml11`           | R <- 0    | ext10.java.commons-xml11 -> parseText                                                                                                                                                               |

## Eight-way audit and portable snapshot

The audit reads every top-level `*.json` example in all eight references,
independently of language and checker. PR4 is read through `git ls-tree` and
`git show 1ca2046:path`. No historical worktree or index is modified.

Three independent projections are checked: `(kind, fsig)`, `(calleeType, fsig)`
and `(source, path)`. Receiver-free calls participate as an empty receiver,
including across different rule kinds. Changing argument selectors, attributes,
language, checker or receiver cannot rescue a duplicate `(kind, fsig)`.
The suite separately tests receiver-independent, kind-independent and source-path
identity behavior.

The committed test contains the complete historical projection snapshot,
factored into a common set and per-reference additions, with per-reference
counts and hashes. Available live references are always read and must retain
every snapshot identity. Newly added live identities extend the audit. Missing
references use the portable snapshot; `YASA_REQUIRE_ALL_REFERENCES=1` makes
any unavailable live reference a test failure. Both measured platforms required
all eight live references.

Projection SHA-256 is computed over the sorted distinct identity strings joined
by LF, without a trailing LF. Content SHA-256 applies the same digest function to
`filename:SHA256(raw UTF-8 file contents)` strings. Existing file line endings are
retained in the content digest.

| Reference | Location                                               | JSON files | Projection keys | Projection SHA-256                                                 | Content SHA-256                                                    |
| --------- | ------------------------------------------------------ | ---------: | --------------: | ------------------------------------------------------------------ | ------------------------------------------------------------------ |
| baseline  | `worktrees/baseline`                                   |         11 |            1320 | `944458e98ff8254694ae7b81edaafa944e7592d43cd0dd782082cad7a63dc2c5` | `13bdde74de31bdff25bd022557510c25b960db13f4ba7b898da765045f4a289a` |
| PR4       | `git show 1ca2046:resource/example-rule-config/*.json` |         12 |            1346 | `8d4e7e8a5792f068d57fe33c966b24d1392a2936808d5621e4537b7de87ac72b` | `46ec96356077d7790c6c68f5865752025c4ff17fe184cf3efdfa47fe386a188a` |
| PR29      | `worktrees-wave12/pr29`                                |         14 |            1369 | `ce47a83e8c3a23e40cd7903513fe7ed3d78cabe074829748299efa8bedc68bdd` | `01e4e262858b7b52d13347f848c51433786bb80e632ae716bd9d6c7f046d7729` |
| PR36      | `worktrees-wave14/pr36`                                |         15 |            1436 | `8f527cd661bd14099a2c57953c3215440ca5c48683df204b29fbc5baeeff0d11` | `6a97d493551c98c000921425b13debd4239068b3bdc5773009c947eb18447d66` |
| PR43      | `worktrees-wave16/pr43`                                |         15 |            1437 | `a25c2c7e1a6a56c9522b748bde1f576718e1c4766d44bafb15d00d40069faa66` | `d3b2f8ab297197992d6026d54d1163ff87dad87e3b47cc790e7ce2ba91f564b3` |
| PR51      | `worktrees-wave18/pr51`                                |         15 |            1440 | `6e10a7f28d870feba91b656be01ceab9701747aea5a4c4402d5957945efb1e6c` | `a8038985655d1f20a02c6c75f361b7ad20cd1a68d5a2c7de390dc514d4b58bbe` |
| PR55      | `worktrees-wave19/pr55`                                |         15 |            1437 | `5c519ae885a0b97a32bdcc997c284f1d88a2b95d94407026ec5f06532a37fbfe` | `92f5ad7a78574abf0cae7710f798328e2b18411aadd5910d4a43d8aad20ee5fd` |
| PR62      | `worktrees-wave20/pr62`                                |         13 |            1440 | `1d114c16dcca6f00ff5ed512983f7a0233f4c6b5e04cd5338f3792b13e598f5a` | `ae5652cf84bf538f4574a2a28e21d87c794feb0be1b675aa6c830fc3f64382ef` |

The eight references contain **110 JSON file instances** and **1978 distinct projection keys**.
The historical union SHA-256 is `027eafa0c2c75881a35f5fbca8f5a4ed770de3b01cca821cbcc7bb9e70830a20`.
The two new packs contribute **120 distinct projection keys** from **60 rules**,
with **zero historical or internal collisions**. The checkout's existing examples
are dynamically audited in addition to the eight required references.

Reference roots can be supplied through `YASA_BASELINE_ROOT`, `YASA_PR4_ROOT`,
`YASA_PR29_ROOT`, `YASA_PR36_ROOT`, `YASA_PR43_ROOT`, `YASA_PR51_ROOT`,
`YASA_PR55_ROOT` and `YASA_PR62_ROOT`. Default sibling paths are resolved
relative to the checkout. `YASA_PR4_ROOT` is optional; normally PR4 is read
from the Git object database.

## Measured validation

Base commit: `eb812a9abfc8faf6fdb41627f3519aa7ce126201`.
Every scan starts a fresh CLI process with `ONLY_CUSTOM` entrypoints,
`loadDefaultRule: false`, `loadExternalRule: true`, one worker, and the selected
language checker plus `sanitizer`. Diagnostics must report every configured
entrypoint. Missing parsers, parse errors, missing entrypoints, malformed SARIF
and unexpected findings fail the suite.

| Language / platform                 | Fixture entrypoints per scan | Clean controls | Production results | Sources removed | Sanitizers removed | Production contextual tags |
| ----------------------------------- | ---------------------------: | -------------: | -----------------: | --------------: | -----------------: | -------------------------: |
| Python / WSL Ubuntu 24.04 / uast4py |                           66 |             20 |                 46 |               0 |                 46 |                          6 |
| Java / Windows / JavaAnalyzer       |                           63 |             20 |                 43 |               0 |                 43 |                          6 |

All **40 clean controls** have zero findings in production and sanitizer-removed
scans. They include a constant at every sink, reassignment and an unselected
argument. Every positive fixture has exactly one expected result, sink attribute,
tag set and sink source line; code flows must identify the same file, valid
source lines, actual source-line text and the expected source and sink.
Six CLI scans analyze **387 entrypoint instances** across **129 distinct fixtures**.

Windows Mocha: **249/249 passed**,
0 skipped, 0 failed (55.810 s).
WSL Python Mocha: **67/67 passed**,
0 skipped, 0 failed (36.025 s).
The primary suites contain **316 passing tests**.
After recording raw-content snapshot hashes, the final standalone schema,
portable-snapshot and loader audit passed another
**185/185 tests**.

The full engine and change-impact TypeScript checks pass, together with an
isolated type check of the new test. Prettier checks all four new files and
`git diff --check` verifies whitespace. Only these four new files are delivered.

## Reproduction commands

PowerShell uses `npx.cmd` to avoid the local execution policy for `npx.ps1`.
This programmatic Mocha invocation runs both schema suites and the three real
Java scans on Windows:

```powershell
$env:YASA_REQUIRE_ALL_REFERENCES = '1'
node --require tsx/cjs -e "const Mocha=require('mocha');const m=new Mocha({timeout:780000,reporter:'json',grep:/batch 10 python real analyzer/,invert:true});m.addFile('test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch10.ts');m.loadFiles();m.run(n=>{process.exitCode=n?1:0})"
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
npx.cmd tsc -p logs/pr65-validation-artifacts/tsconfig.test.json --noEmit
npx.cmd prettier --check resource/example-rule-config/rule_config_python_extended_ext10.json resource/example-rule-config/rule_config_java_extended_ext10.json test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch10.ts docs/guide/extended-python-java-ruleconfigs-batch10.md
git diff --check
git diff --cached --check
```

The extra isolated test-typecheck config above is retained in local validation
artifacts. The two required typechecks use the repository's existing configs.
On Linux, set `YASA_UAST4PY` to a real parser binary (or set
`YASA_UAST_SDK_PATH` to its SDK directory) and use native Linux dependencies:

```bash
YASA_REQUIRE_ALL_REFERENCES=1 YASA_UAST4PY=/absolute/path/to/uast4py \
node --require tsx/cjs -e 'const Mocha=require("mocha");const m=new Mocha({timeout:780000,reporter:"json",grep:/batch 10 python real analyzer/});m.addFile("test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch10.ts");m.loadFiles();m.run(n=>{process.exitCode=n?1:0})'
```

For a standalone checkout without the historical worktrees, omit
`YASA_REQUIRE_ALL_REFERENCES` to exercise the complete portable snapshot.
The measured WSL command was:

```powershell
wsl -e bash $WSL_REPO_ROOT/logs/pr65-validation-artifacts/run-linux.sh
```

The WSL runner copies this checkout's source, resource, configuration and test
files into a private runtime. All **340 input files** are SHA-256 checked against
the checkout and runtime before scans. Only dependency packages and Linux
executables come from the existing local cache. All seven directory references
remain live reads, and PR4 uses the existing Git object database. The runner's
EXIT/signal cleanup archives reports and unmounts the private tmpfs on success
and failure. The final run confirmed that the runtime was no longer mounted.

The exact six measured CLI commands follow. Each output directory retains
`rules.json`, `cli.json`, `command.json`, diagnostics, transcript and real SARIF.
Python paths identify the temporary runtime before it was unmounted; its files
are preserved in `wsl-reports.tar.gz`.

### Java / production

```powershell
node '--require' 'tsx/cjs' '$REPO_ROOT\src\main.ts' '--configFilePath' '$REPO_ROOT\logs\pr65-validation-artifacts\java-R8zG9s\production\cli.json' '--ruleConfigFile' '$REPO_ROOT\logs\pr65-validation-artifacts\java-R8zG9s\production\rules.json' '--entrypointMode' 'ONLY_CUSTOM' '--report' '$REPO_ROOT\logs\pr65-validation-artifacts\java-R8zG9s\production' '--intermediate-dir' '$REPO_ROOT\logs\pr65-validation-artifacts\java-R8zG9s\production\intermediate' '$REPO_ROOT\logs\pr65-validation-artifacts\java-R8zG9s\project'
```

### Java / without-sources

```powershell
node '--require' 'tsx/cjs' '$REPO_ROOT\src\main.ts' '--configFilePath' '$REPO_ROOT\logs\pr65-validation-artifacts\java-R8zG9s\without-sources\cli.json' '--ruleConfigFile' '$REPO_ROOT\logs\pr65-validation-artifacts\java-R8zG9s\without-sources\rules.json' '--entrypointMode' 'ONLY_CUSTOM' '--report' '$REPO_ROOT\logs\pr65-validation-artifacts\java-R8zG9s\without-sources' '--intermediate-dir' '$REPO_ROOT\logs\pr65-validation-artifacts\java-R8zG9s\without-sources\intermediate' '$REPO_ROOT\logs\pr65-validation-artifacts\java-R8zG9s\project'
```

### Java / without-sanitizers

```powershell
node '--require' 'tsx/cjs' '$REPO_ROOT\src\main.ts' '--configFilePath' '$REPO_ROOT\logs\pr65-validation-artifacts\java-R8zG9s\without-sanitizers\cli.json' '--ruleConfigFile' '$REPO_ROOT\logs\pr65-validation-artifacts\java-R8zG9s\without-sanitizers\rules.json' '--entrypointMode' 'ONLY_CUSTOM' '--report' '$REPO_ROOT\logs\pr65-validation-artifacts\java-R8zG9s\without-sanitizers' '--intermediate-dir' '$REPO_ROOT\logs\pr65-validation-artifacts\java-R8zG9s\without-sanitizers\intermediate' '$REPO_ROOT\logs\pr65-validation-artifacts\java-R8zG9s\project'
```

### Python / production

```bash
$WSL_REPO_ROOT/logs/pr65-validation-artifacts/linux-runtime/tools/node --require tsx/cjs $WSL_REPO_ROOT/logs/pr65-validation-artifacts/linux-runtime/src/main.ts --configFilePath $WSL_REPO_ROOT/logs/pr65-validation-artifacts/linux-runtime/logs/pr65-validation-artifacts/python-qvKkSD/production/cli.json --ruleConfigFile $WSL_REPO_ROOT/logs/pr65-validation-artifacts/linux-runtime/logs/pr65-validation-artifacts/python-qvKkSD/production/rules.json --entrypointMode ONLY_CUSTOM --report $WSL_REPO_ROOT/logs/pr65-validation-artifacts/linux-runtime/logs/pr65-validation-artifacts/python-qvKkSD/production --intermediate-dir $WSL_REPO_ROOT/logs/pr65-validation-artifacts/linux-runtime/logs/pr65-validation-artifacts/python-qvKkSD/production/intermediate $WSL_REPO_ROOT/logs/pr65-validation-artifacts/linux-runtime/logs/pr65-validation-artifacts/python-qvKkSD/project --uastSDKPath $WSL_REPO_ROOT/logs/pr65-validation-artifacts/linux-runtime/tools/uast4py
```

### Python / without-sources

```bash
$WSL_REPO_ROOT/logs/pr65-validation-artifacts/linux-runtime/tools/node --require tsx/cjs $WSL_REPO_ROOT/logs/pr65-validation-artifacts/linux-runtime/src/main.ts --configFilePath $WSL_REPO_ROOT/logs/pr65-validation-artifacts/linux-runtime/logs/pr65-validation-artifacts/python-qvKkSD/without-sources/cli.json --ruleConfigFile $WSL_REPO_ROOT/logs/pr65-validation-artifacts/linux-runtime/logs/pr65-validation-artifacts/python-qvKkSD/without-sources/rules.json --entrypointMode ONLY_CUSTOM --report $WSL_REPO_ROOT/logs/pr65-validation-artifacts/linux-runtime/logs/pr65-validation-artifacts/python-qvKkSD/without-sources --intermediate-dir $WSL_REPO_ROOT/logs/pr65-validation-artifacts/linux-runtime/logs/pr65-validation-artifacts/python-qvKkSD/without-sources/intermediate $WSL_REPO_ROOT/logs/pr65-validation-artifacts/linux-runtime/logs/pr65-validation-artifacts/python-qvKkSD/project --uastSDKPath $WSL_REPO_ROOT/logs/pr65-validation-artifacts/linux-runtime/tools/uast4py
```

### Python / without-sanitizers

```bash
$WSL_REPO_ROOT/logs/pr65-validation-artifacts/linux-runtime/tools/node --require tsx/cjs $WSL_REPO_ROOT/logs/pr65-validation-artifacts/linux-runtime/src/main.ts --configFilePath $WSL_REPO_ROOT/logs/pr65-validation-artifacts/linux-runtime/logs/pr65-validation-artifacts/python-qvKkSD/without-sanitizers/cli.json --ruleConfigFile $WSL_REPO_ROOT/logs/pr65-validation-artifacts/linux-runtime/logs/pr65-validation-artifacts/python-qvKkSD/without-sanitizers/rules.json --entrypointMode ONLY_CUSTOM --report $WSL_REPO_ROOT/logs/pr65-validation-artifacts/linux-runtime/logs/pr65-validation-artifacts/python-qvKkSD/without-sanitizers --intermediate-dir $WSL_REPO_ROOT/logs/pr65-validation-artifacts/linux-runtime/logs/pr65-validation-artifacts/python-qvKkSD/without-sanitizers/intermediate $WSL_REPO_ROOT/logs/pr65-validation-artifacts/linux-runtime/logs/pr65-validation-artifacts/python-qvKkSD/project --uastSDKPath $WSL_REPO_ROOT/logs/pr65-validation-artifacts/linux-runtime/tools/uast4py
```

Positive scans must emit a real SARIF `version: "2.1.0"` report with exactly one
run and the expected results. This engine may omit `report.sarif` for an empty
scan; the suite then requires a completed scan summary with `findingCount: 0`.
No synthetic SARIF file is created.

## Artifacts and delivery hygiene

Fixtures, runtime packages, input hashes, commands, diagnostics, SARIF, all
transcripts and Mocha JSON reports remain under gitignored
`logs/pr65-validation-artifacts`. Loader state is saved and restored.

Before commit, the temporary Windows `node_modules` junction is removed and
there is no checkout-root `report/` directory. The patch contains exactly two
packs, this suite and this guide. Delivery uses one strict `git format-patch`
commit, read-only `git apply --check --index` against `worktrees/baseline`,
and a push to `myfork` with remote/local SHA equality verified. The external
deliverables are restricted to the two requested PR65 filenames.
