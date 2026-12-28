# Extended Python and Java security RuleConfigs, batch 7

This opt-in batch adds exactly 60 rules in two single-language packs: each has
6 return-value sources, 18 argument-specific sinks and 6 contextual return-value
sanitizers. The only production changes are the two new JSON files. Existing
engine code, checker registries, manifests and default configuration are unchanged.

本批次新增 Python、Java 各 30 条规则，共 60 条。每种语言包含 6 个返回值污点源、
18 个精确参数污点汇和 6 个上下文返回值净化器。规则按需加载，不更改默认配置。

## Loading and scope

- Python pack: `resource/example-rule-config/rule_config_python_extended_ext7.json`,
  checker `taint_flow_python_input`, analyzer `PythonAnalyzer` with a real Linux `uast4py`.
- Java pack: `resource/example-rule-config/rule_config_java_extended_ext7.json`,
  checker `taint_flow_java_input`, analyzer `JavaAnalyzer`.
- Add the `sanitizer` checker when sanitizer tags are required. Each pack retains
  just its own language checker in `checkerIds`; the CLI config enables both checkers.
- All source scopes are `all`; all selectors are zero-based explicit argument
  positions. There are no catch-all `*` selectors or signature regexes.
- Python signatures match the modeled call spelling. `request` denotes the
  framework request, `environment` a Jinja environment, and `lookup` a Mako
  template lookup. Different receiver names or import aliases require a local
  adaptation. Java rules use fully qualified receiver types; fixtures explicitly
  import `java.lang.String` and `java.lang.System` for this base's type resolution.
- Path and library selection, SQL fragments, template expressions and XML input
  are review signals. The packs do not prove that every matching API invocation
  is exploitable. XML file rules model untrusted file selection, without claiming
  external entities are enabled by default. SQL fragment construction can become
  dangerous when the fragment is later executed. The fixtures are inert source
  text: the real YASA analyzers parse and analyze them; the fixture programs and
  external framework libraries are never executed.

## Sanitizer contract

Every sanitizer uses `FunctionCallSanitizer`, `SANITIZER.FILTER_BY_FUNCTIONCALL`,
`args: ["0"]` and `argNum: 1`. Tags attach to the returned value and only match a
sink that explicitly lists that ID. Calling an encoder and ignoring its return
value leaves the original input unmitigated. Overloads with extra arguments are
deliberately outside the one-argument contract.

Five HTML encoders per language are linked only to HTML text-fragment sinks:
Python `pyramid.response.Response` and Java jsoup `Element.html`. This context
means encoded ordinary text, not JavaScript, CSS, URL validation, arbitrary
attribute interpolation or trusted template source. In particular, HTML 3 entity
escaping is not promoted to an attribute-context guarantee. Escaping never
sanitizes SQL, file paths, commands or template expressions.

The sixth Python sanitizer, `regex.escape`, is linked only to the pattern argument
of `regex.fullmatch`. Java `Matcher.quoteReplacement` is linked only to the
replacement argument of `String.replaceFirst`, not its regex-pattern argument.
These are distinct regex contexts.

YASA retains annotated findings in SARIF on this base. A sanitized fixture still
has one result, with exactly its contextual ID in `matchedSanitizerTags`. Removing
sanitizers removes all tags while retaining the same finding count. This suite
checks this behavior explicitly; it does not count tagged results as suppressed.

Relevant upstream API contracts: [Jinja forceescape](https://github.com/pallets/jinja/blob/main/src/jinja2/filters.py),
[Django force_escape](https://docs.djangoproject.com/en/6.0/ref/templates/builtins/#force-escape),
[unbescape HTML encoders](https://www.unbescape.org/apidocs/unbescape/1.0/org/unbescape/html/HtmlEscape.html),
[jsoup Entities](https://jsoup.org/apidocs/org/jsoup/nodes/Entities),
[Apache Commons Text](https://commons.apache.org/proper/commons-text/apidocs/org/apache/commons/text/StringEscapeUtils.html),
and [Wicket markup escaping](https://nightlies.apache.org/wicket/apidocs/11.x/org.apache.wicket.util/org/apache/wicket/util/string/Strings.html).

## Complete 60-rule inventory

`Return` means the return value becomes a source. `R <- 0` means the returned
value receives the sanitizer tag. Empty receivers in Python use the complete
textual signature shown. Sanitizer IDs are listed in full.

### Python: 30 rules

| #   | Kind      | Receiver    | Signature                                     | Selection | Attribute / contextual sanitizer ID                                                                                                                                   |
| --- | --------- | ----------- | --------------------------------------------- | --------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| P01 | Source    | `(textual)` | `request.cookies.get`                         | Return    | external request data                                                                                                                                                 |
| P02 | Source    | `(textual)` | `request.GET.get`                             | Return    | external request data                                                                                                                                                 |
| P03 | Source    | `(textual)` | `request.POST.get`                            | Return    | external request data                                                                                                                                                 |
| P04 | Source    | `(textual)` | `request.path_params.get`                     | Return    | external request data                                                                                                                                                 |
| P05 | Source    | `(textual)` | `request.get_secure_cookie`                   | Return    | external request data                                                                                                                                                 |
| P06 | Source    | `(textual)` | `request.matchdict.get`                       | Return    | external request data                                                                                                                                                 |
| P07 | Sink      | `(textual)` | `subprocess.getstatusoutput`                  | 0         | PythonCommandExec                                                                                                                                                     |
| P08 | Sink      | `(textual)` | `os.posix_spawn`                              | 0         | PythonExecutableSelection                                                                                                                                             |
| P09 | Sink      | `(textual)` | `os.spawnv`                                   | 1         | PythonExecutableSelection                                                                                                                                             |
| P10 | Sink      | `(textual)` | `sqlalchemy.literal_column`                   | 0         | PythonSQLFragment                                                                                                                                                     |
| P11 | Sink      | `(textual)` | `psycopg.sql.SQL`                             | 0         | PythonSQLFragment                                                                                                                                                     |
| P12 | Sink      | `(textual)` | `sqlite3.connect`                             | 0         | PythonDatabasePath                                                                                                                                                    |
| P13 | Sink      | `(textual)` | `requests.head`                               | 0         | PythonSSRF                                                                                                                                                            |
| P14 | Sink      | `(textual)` | `urllib3.request`                             | 1         | PythonSSRF                                                                                                                                                            |
| P15 | Sink      | `(textual)` | `aiohttp.request`                             | 1         | PythonSSRF                                                                                                                                                            |
| P16 | Sink      | `(textual)` | `xml.etree.ElementTree.parse`                 | 0         | PythonXMLFileParsing                                                                                                                                                  |
| P17 | Sink      | `(textual)` | `yaml.unsafe_load_all`                        | 0         | PythonDeserialization                                                                                                                                                 |
| P18 | Sink      | `(textual)` | `environment.compile_expression`              | 0         | PythonTemplateExpression                                                                                                                                              |
| P19 | Sink      | `(textual)` | `chameleon.PageTemplate`                      | 0         | PythonTemplateInjection                                                                                                                                               |
| P20 | Sink      | `(textual)` | `pyramid.response.Response`                   | 0         | PythonHTMLTextFragment; IDs: ext7.python.jinja-forceescape, ext7.python.mako-html, ext7.python.markup-silent, ext7.python.bottle-html, ext7.python.django-forceescape |
| P21 | Sink      | `(textual)` | `flask.redirect`                              | 0         | PythonOpenRedirect                                                                                                                                                    |
| P22 | Sink      | `(textual)` | `shutil.copytree`                             | 0, 1      | PythonPathTraversal                                                                                                                                                   |
| P23 | Sink      | `(textual)` | `regex.fullmatch`                             | 0         | PythonRegexInjection; IDs: ext7.python.regex-literal                                                                                                                  |
| P24 | Sink      | `(textual)` | `lookup.get_template`                         | 0         | PythonTemplatePath                                                                                                                                                    |
| P25 | Sanitizer | `(textual)` | `jinja2.filters.do_forceescape`               | R <- 0    | ext7.python.jinja-forceescape                                                                                                                                         |
| P26 | Sanitizer | `(textual)` | `mako.filters.html_escape`                    | R <- 0    | ext7.python.mako-html                                                                                                                                                 |
| P27 | Sanitizer | `(textual)` | `markupsafe.escape_silent`                    | R <- 0    | ext7.python.markup-silent                                                                                                                                             |
| P28 | Sanitizer | `(textual)` | `bottle.html_escape`                          | R <- 0    | ext7.python.bottle-html                                                                                                                                               |
| P29 | Sanitizer | `(textual)` | `django.template.defaultfilters.force_escape` | R <- 0    | ext7.python.django-forceescape                                                                                                                                        |
| P30 | Sanitizer | `(textual)` | `regex.escape`                                | R <- 0    | ext7.python.regex-literal                                                                                                                                             |

### Java: 30 rules

| #   | Kind      | Receiver                                           | Signature                 | Selection | Attribute / contextual sanitizer ID                                                                                                                   |
| --- | --------- | -------------------------------------------------- | ------------------------- | --------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| J01 | Source    | `jakarta.servlet.http.HttpServletRequest`          | `getParameter`            | Return    | external request data                                                                                                                                 |
| J02 | Source    | `jakarta.servlet.http.HttpServletRequest`          | `getRequestedSessionId`   | Return    | external request data                                                                                                                                 |
| J03 | Source    | `io.netty.handler.codec.http.HttpHeaders`          | `getAsString`             | Return    | external request data                                                                                                                                 |
| J04 | Source    | `org.springframework.web.util.ServletRequestUtils` | `getStringParameter`      | Return    | external request data                                                                                                                                 |
| J05 | Source    | `io.micronaut.http.HttpRequest`                    | `getPath`                 | Return    | external request data                                                                                                                                 |
| J06 | Source    | `jakarta.ws.rs.core.HttpHeaders`                   | `getHeaderString`         | Return    | external request data                                                                                                                                 |
| J07 | Sink      | `java.sql.Connection`                              | `prepareStatement`        | 0         | JavaSqlInjection                                                                                                                                      |
| J08 | Sink      | `java.sql.Connection`                              | `prepareCall`             | 0         | JavaSqlInjection                                                                                                                                      |
| J09 | Sink      | `org.springframework.jdbc.core.JdbcTemplate`       | `queryForObject`          | 0         | JavaSqlInjection                                                                                                                                      |
| J10 | Sink      | `org.springframework.jdbc.core.JdbcTemplate`       | `batchUpdate`             | 0         | JavaSqlInjection                                                                                                                                      |
| J11 | Sink      | `jakarta.persistence.EntityManager`                | `createQuery`             | 0         | JavaQueryInjection                                                                                                                                    |
| J12 | Sink      | `org.hibernate.Session`                            | `createSelectionQuery`    | 0         | JavaQueryInjection                                                                                                                                    |
| J13 | Sink      | `org.hibernate.Session`                            | `createMutationQuery`     | 0         | JavaQueryInjection                                                                                                                                    |
| J14 | Sink      | `java.lang.System`                                 | `loadLibrary`             | 0         | JavaNativeLibrarySelection                                                                                                                            |
| J15 | Sink      | `java.nio.file.Files`                              | `createSymbolicLink`      | 0, 1      | JavaPathTraversal                                                                                                                                     |
| J16 | Sink      | `java.nio.file.Files`                              | `createLink`              | 0, 1      | JavaPathTraversal                                                                                                                                     |
| J17 | Sink      | `java.nio.file.Files`                              | `move`                    | 0, 1      | JavaPathTraversal                                                                                                                                     |
| J18 | Sink      | `java.nio.file.Files`                              | `setPosixFilePermissions` | 0         | JavaPathTraversal                                                                                                                                     |
| J19 | Sink      | `java.nio.file.Files`                              | `newBufferedReader`       | 0         | JavaPathTraversal                                                                                                                                     |
| J20 | Sink      | `java.nio.file.Files`                              | `newBufferedWriter`       | 0         | JavaPathTraversal                                                                                                                                     |
| J21 | Sink      | `java.lang.String`                                 | `replaceFirst`            | 1         | JavaRegexReplacementInjection; IDs: ext7.java.regex-replacement                                                                                       |
| J22 | Sink      | `jakarta.xml.bind.Unmarshaller`                    | `unmarshal`               | 0         | JavaXMLFileParsing                                                                                                                                    |
| J23 | Sink      | `freemarker.template.Configuration`                | `getTemplate`             | 0         | JavaTemplatePath                                                                                                                                      |
| J24 | Sink      | `org.jsoup.nodes.Element`                          | `html`                    | 0         | JavaHTMLTextFragment; IDs: ext7.java.html4-xmlstyle, ext7.java.html5-xmlstyle, ext7.java.jsoup-html, ext7.java.commons-html3, ext7.java.wicket-markup |
| J25 | Sanitizer | `org.unbescape.html.HtmlEscape`                    | `escapeHtml4Xml`          | R <- 0    | ext7.java.html4-xmlstyle                                                                                                                              |
| J26 | Sanitizer | `org.unbescape.html.HtmlEscape`                    | `escapeHtml5Xml`          | R <- 0    | ext7.java.html5-xmlstyle                                                                                                                              |
| J27 | Sanitizer | `org.jsoup.nodes.Entities`                         | `escape`                  | R <- 0    | ext7.java.jsoup-html                                                                                                                                  |
| J28 | Sanitizer | `org.apache.commons.text.StringEscapeUtils`        | `escapeHtml3`             | R <- 0    | ext7.java.commons-html3                                                                                                                               |
| J29 | Sanitizer | `org.apache.wicket.util.string.Strings`            | `escapeMarkup`            | R <- 0    | ext7.java.wicket-markup                                                                                                                               |
| J30 | Sanitizer | `java.util.regex.Matcher`                          | `quoteReplacement`        | R <- 0    | ext7.java.regex-replacement                                                                                                                           |

## Strict seven-way deduplication

The audit reads **every JSON file in all seven references**, including unrelated
languages. It compares the new rules against the historical union and against
each other using independent projections:

1. `(kind, fsig)`, deliberately ignoring language, checker IDs, receiver types,
   arguments, attributes and sanitizer IDs;
2. `(calleeType, fsig)` when the rule specifies a receiver, independently of kind;
3. `(source, path)` for field sources, sharing the source identity namespace.

Repeated baseline rules among old references are unioned; no existing reference
is modified. All 60 new rules are distinct under these projections: **90 new
projections, zero internal collisions and zero historical collisions**. Across
97 historical JSON-file instances, the portable union contains **1,421** identities.

The tracked test embeds the complete baseline projections plus the complete
additions for each reference, with checked SHA-256 counts. It also reads every
available live reference and the current checkout, rejects lost historical keys,
and includes any newly added live keys. Snapshot-only mode is tested separately.
`YASA_REQUIRE_ALL_REFERENCES=1` requires all seven live references and never
silently substitutes a snapshot. `PR4` is read using `git ls-tree` and `git show
1ca2046:<path>`; `YASA_PR4_ROOT` can instead supply a read-only checkout.

Inventory hashes are SHA-256 of unique, lexicographically sorted projection
strings joined with LF and no trailing LF. Content hashes are SHA-256 of sorted
`basename:SHA256(original UTF-8 file bytes)` rows joined the same way. CRLF in a
worktree is significant for content hashes. The values below were measured on
2026-12-28; Windows and WSL live audit inventories match.

| Reference | Live root / revision    | JSON files | Projections | Inventory SHA-256                                                  | Content SHA-256                                                    |
| --------- | ----------------------- | ---------: | ----------: | ------------------------------------------------------------------ | ------------------------------------------------------------------ |
| baseline  | `worktrees/baseline`    |         11 |        1031 | `ac9bf1a61aa73bd2f91faf3fcb4b2e2df922637b80f568b49fe56387ae56f675` | `13bdde74de31bdff25bd022557510c25b960db13f4ba7b898da765045f4a289a` |
| PR4       | `1ca2046`               |         12 |        1044 | `a9ec5c04b990de1c398da62a2e07a5899eafc8f42e7f4fa5366dee5dad2630da` | `46ec96356077d7790c6c68f5865752025c4ff17fe184cf3efdfa47fe386a188a` |
| PR29      | `worktrees-wave12/pr29` |         14 |        1069 | `4b23a54dc40eac59b7808832a6f022d7d11f8e7501c95bcb7b042158fdefb487` | `01e4e262858b7b52d13347f848c51433786bb80e632ae716bd9d6c7f046d7729` |
| PR36      | `worktrees-wave14/pr36` |         15 |        1110 | `29f06b0437e72e2efd9c08f6250f40c859cd0d5a50cce7b08dda0dffbbdf1ffe` | `6a97d493551c98c000921425b13debd4239068b3bdc5773009c947eb18447d66` |
| PR43      | `worktrees-wave16/pr43` |         15 |        1122 | `1fe0bac116d237ba93408bc2944969c8faa72d99d96861857c980ac9101e33a7` | `d3b2f8ab297197992d6026d54d1163ff87dad87e3b47cc790e7ce2ba91f564b3` |
| PR51      | `worktrees-wave18/pr51` |         15 |        1117 | `7aa335aca689bad97d8d640e66d72c1054ffb9ca81f45e616cc84c6a9c8fc7b4` | `a8038985655d1f20a02c6c75f361b7ad20cd1a68d5a2c7de390dc514d4b58bbe` |
| PR55      | `worktrees-wave19/pr55` |         15 |        1118 | `5885e6e4cbd385262e42411b35433ae163478940a8a2e08b42b055ec82e5a489` | `92f5ad7a78574abf0cae7710f798328e2b18411aadd5910d4a43d8aad20ee5fd` |

Worktree roots can be supplied with `YASA_BASELINE_ROOT`, `YASA_PR29_ROOT`,
`YASA_PR36_ROOT`, `YASA_PR43_ROOT`, `YASA_PR51_ROOT` and `YASA_PR55_ROOT`.
Otherwise the test discovers the requested sibling worktrees relative to the
checkout. Standalone checkouts retain the full portable historical audit.

## Measured validation

Base: `eb812a9abfc8faf6fdb41627f3519aa7ce126201`. Every CLI scan is a fresh
process using the current base engine, the new pack, `ONLY_CUSTOM` entrypoints,
`loadDefaultRule: false`, `loadExternalRule: true` and the language checker plus
`sanitizer`. Scanner summaries must confirm every configured entrypoint. Missing
parsers, unmatched entrypoints and parse errors fail the suite; there are no skips,
mock analyzers or fabricated SARIF reports.

| Language / platform                 | Fixture entrypoints per scan | Clean controls | Production SARIF results | Sources removed | Sanitizers removed | Production contextual tags |
| ----------------------------------- | ---------------------------: | -------------: | -----------------------: | --------------: | -----------------: | -------------------------: |
| Python / WSL Ubuntu 24.04 / uast4py |                           64 |             20 |                       44 |               0 |                 44 |                          6 |
| Java / Windows / JavaAnalyzer       |                           66 |             20 |                       46 |               0 |                 46 |                          6 |

All **40 clean controls** have zero findings in both production and sanitizer-removed
scans. Each covers a literal at every sink plus reassignment and an unselected
argument. Source-removed scans contain zero findings across all 130 entrypoints.
Six scans analyze 390 entrypoint instances in total. Every positive fixture has
exactly one expected sink, attribute and contextual tag set, with source-to-sink
code-flow snippets and valid physical source locations. Extra tests check copy/link
destinations, wrong sanitizer contexts, discarded returns and extra-argument overloads.

Windows Mocha: **252/252 passed**, 0 skipped, 0 failed
(44.315 s). WSL Python Mocha: **65/65 passed**,
0 skipped, 0 failed (25.940 s). Combined: **317 passing tests**.

The required full engine type check, change-impact type check, an additional
isolated type check of the new test, Prettier check of all four files and Git
whitespace checks pass. The patch contains exactly four added files and zero
modified existing files.

## Reproduction commands

In PowerShell, use `npx.cmd` to avoid a local policy blocking `npx.ps1`. The actual
Windows run uses the same Mocha API through the retained artifact runner; this
equivalent command runs both schema suites and the three Java CLI scans:

```powershell
$env:YASA_REQUIRE_ALL_REFERENCES = '1'
npx.cmd mocha --no-config --no-package --require tsx/cjs --timeout 780000 --reporter json --grep 'batch 7 python real analyzer' --invert test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch7.ts
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
npx.cmd tsc -p logs/pr62-validation-artifacts/tsconfig.test.json --noEmit
npx.cmd prettier --check resource/example-rule-config/rule_config_python_extended_ext7.json resource/example-rule-config/rule_config_java_extended_ext7.json test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch7.ts docs/guide/extended-python-java-ruleconfigs-batch7.md
git diff --check
git diff --cached --check
```

On Linux, use native Linux dependencies and set `YASA_UAST4PY` to the real parser
executable (or `YASA_UAST_SDK_PATH` to its SDK directory). With all seven reference
roots available, the matching Python command is:

```bash
YASA_REQUIRE_ALL_REFERENCES=1 YASA_UAST4PY=/absolute/path/to/uast4py \
  npx mocha --no-config --no-package --require tsx/cjs --timeout 780000 --reporter json \
  --grep 'batch 7 python real analyzer' \
  test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch7.ts
```

The measured WSL run uses a private runtime at
`logs/pr62-validation-artifacts/linux-runtime`, with native Node, esbuild, dependency
packages and `uast4py`. All 340 engine/config/test input files are copied from this
PR62 checkout and SHA-256 checked against the runtime; only dependency packages
and Linux executables come from the existing local cache. All six references are
read directly from the live Windows worktrees, and `GIT_DIR` points at the existing
read-only object database for PR4. The retained local invocation is:

```powershell
wsl -e bash $WSL_REPO_ROOT/logs/pr62-validation-artifacts/run-linux.sh
```

For each language the suite writes `rules.json` and `cli.json` into the production,
without-sources and without-sanitizers output directories. The exact CLI argument
arrays, including the real executable and absolute paths, are saved as
`command.json`; each fresh process has the following form:

```bash
node --require tsx/cjs "$ROOT/src/main.ts" \
  --configFilePath "$OUTPUT/cli.json" --ruleConfigFile "$OUTPUT/rules.json" \
  --entrypointMode ONLY_CUSTOM --report "$OUTPUT" \
  --intermediate-dir "$OUTPUT/intermediate" "$PROJECT"
# Python adds: --uastSDKPath "$YASA_UAST4PY"
```

Reports use SARIF `version: "2.1.0"`. This base can omit `report.sarif` for a
zero-finding scan; the test then requires a completed diagnostic summary with
`findingCount: 0`. Positive scans must emit the real report, one run, and the
exact expected results. No empty report is synthesized.

## Validation artifacts and delivery hygiene

All intermediate scripts, runtime archives, fixtures, CLI configs, exact commands,
transcripts, diagnostics, SARIF files, audit hashes and test summaries are kept
under gitignored `logs/pr62-validation-artifacts`. `wsl-reports.tar.gz` preserves
the Python reports before the temporary runtime is unmounted. Loader state is
saved and restored so this suite can coexist with other tests.

The temporary Windows `node_modules` junction and any checkout-root `report/`
directory are removed before commit. Only the two packs, the test and this guide
are staged. Delivery uses a single strict `git format-patch` commit, followed by
read-only `git apply --check --index` against `worktrees/baseline`, and a push to
`myfork` with remote/local SHA equality checked. The external patch and bilingual
description are written only to the two requested PR62 deliverable paths.
