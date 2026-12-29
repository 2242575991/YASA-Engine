# Extended Python and Java RuleConfig packs: batch 13

PR71 adds 60 rule definitions in two optional packs: each contains six return-value sources, 18 sinks, and six contextual return-value sanitizers. The packs use only the existing `taint_flow_python_input` and `taint_flow_java_input` checkers. Arguments are zero-based. Fixture programs are parsed and analyzed; they are never executed.

## Runtime format and scope

Python uses the canonical `sanitizers.FunctionCallSanitizer` group. Java uses the engine's supported flat sanitizer list, and every item explicitly declares `sanitizerType: "FunctionCallSanitizer"`. All 12 items declare `sanitizerScenario: "SANITIZER.FILTER_BY_FUNCTIONCALL"`, `argNum: 1`, and `args: ["0"]`. Each `ext13.python.*` or `ext13.java.*` ID is unique, and every sink reference resolves within its own pack.

**Base-engine compatibility exception:** at base commit `eb812a9abfc8faf6fdb41627f3519aa7ce126201`, `JavaAnalyzer.loadAllSanitizer()` iterates `ruleConfig.sanitizers` directly. A grouped Java object throws `TypeError: ruleConfig.sanitizers is not iterable`, even though the shared sanitizer loader accepts it. A flat canonical Java list preserves actual CLI compatibility and the four-new-files limit. This is an explicit exception to the requested grouped Java representation. The tests scan the delivered representation directly; they do not flatten it, patch the analyzer, or substitute a registry.

All sources use `scopeFile: "all"` and `scopeFunc: "all"`. Python signatures involving receiver names, such as `s3.download_file` or `frame.query`, describe the exact configured qualified call spelling. Java rules additionally constrain the receiver type. These opt-in examples model trust boundaries and review candidates; a tainted SQL conversion, AI template, archive entry name, or peer identity does not establish exploitability by itself.

## Complete 60-rule inventory

For sources, `return` means the returned value is tainted. For sanitizers, `return(0); arity=1` means only the return value from a one-argument call receives the tag. Sanitizer contexts below describe the intended embedding; a tag is not an unrestricted security guarantee.

### Python (30 rules)

| #   | Kind      | Signature                                             | Receiver type             | Selected value       | Context / local ID                                                                                                                                |
| --- | --------- | ----------------------------------------------------- | ------------------------- | -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | source    | `request.query_params.getlist`                        | qualified Python spelling | `return`             | Starlette multi-value query input                                                                                                                 |
| 2   | source    | `request.get_body_arguments`                          | qualified Python spelling | `return`             | Tornado form body values                                                                                                                          |
| 3   | source    | `context.peer`                                        | qualified Python spelling | `return`             | gRPC peer identity string; trust boundary review                                                                                                  |
| 4   | source    | `bedrock.invoke_model`                                | qualified Python spelling | `return`             | Amazon Bedrock model response                                                                                                                     |
| 5   | source    | `pandas.read_json`                                    | qualified Python spelling | `return`             | Externally supplied JSON data frame                                                                                                               |
| 6   | source    | `event.get_body`                                      | qualified Python spelling | `return`             | Azure Event Hub event bytes                                                                                                                       |
| 7   | sink      | `pandas.read_sql_query`                               | qualified Python spelling | `0`                  | SQL text; `PythonSQLQuery`                                                                                                                        |
| 8   | sink      | `polars.read_database`                                | qualified Python spelling | `0`                  | SQL text; `PythonSQLQuery`                                                                                                                        |
| 9   | sink      | `duckdb.sql`                                          | qualified Python spelling | `0`                  | SQL text; `PythonSQLQuery`                                                                                                                        |
| 10  | sink      | `frame.query`                                         | qualified Python spelling | `0`                  | Data frame expression; `PythonDataFrameExpression`                                                                                                |
| 11  | sink      | `langchain_core.prompts.PromptTemplate.from_template` | qualified Python spelling | `0`                  | AI prompt template structure; review boundary; `PythonPromptTemplateStructure`                                                                    |
| 12  | sink      | `fsspec.open`                                         | qualified Python spelling | `0`                  | Local or remote filesystem URI; `PythonFilesystemURI`                                                                                             |
| 13  | sink      | `smart_open.open`                                     | qualified Python spelling | `0`                  | Local or cloud object URI; `PythonCloudObjectURI`                                                                                                 |
| 14  | sink      | `s3.download_file`                                    | qualified Python spelling | `2`                  | Download destination path; `PythonCloudDownloadPath`                                                                                              |
| 15  | sink      | `s3.upload_file`                                      | qualified Python spelling | `0`                  | Upload source path; `PythonCloudUploadPath`                                                                                                       |
| 16  | sink      | `zip_archive.extract`                                 | qualified Python spelling | `1`                  | Extraction destination; `PythonArchiveDestination`                                                                                                |
| 17  | sink      | `tarfile.open`                                        | qualified Python spelling | `0`                  | Archive filename; `PythonArchivePath`                                                                                                             |
| 18  | sink      | `os.posix_spawnp`                                     | qualified Python spelling | `0`                  | PATH executable selection; `PythonExecutableSelection`                                                                                            |
| 19  | sink      | `os.spawnvp`                                          | qualified Python spelling | `1`                  | PATH executable selection; `PythonExecutableSelection`                                                                                            |
| 20  | sink      | `tornado.template.Template`                           | qualified Python spelling | `0`                  | Tornado template source; `PythonTemplateStructure`                                                                                                |
| 21  | sink      | `webob.Response`                                      | qualified Python spelling | `0`                  | HTML text fragment; `PythonHTMLTextFragment`; tags: `ext13.python.mistune-html`, `ext13.python.mistune-entity`, `ext13.python.django-filter-html` |
| 22  | sink      | `ldap_connection.search`                              | qualified Python spelling | `1`                  | LDAP assertion value; `PythonLDAPFilterValue`; tags: `ext13.python.ldap-filter`                                                                   |
| 23  | sink      | `ldap_connection.modify_dn`                           | qualified Python spelling | `1`                  | LDAP relative name value; `PythonLDAPRDNValue`; tags: `ext13.python.ldap-rdn`                                                                     |
| 24  | sink      | `js2py.eval_js`                                       | qualified Python spelling | `0`                  | JavaScript quoted string content; `PythonJavaScriptString`; tags: `ext13.python.django-js-string`                                                 |
| 25  | sanitizer | `mistune.escape`                                      | qualified Python spelling | `return(0); arity=1` | HTML text only; `ext13.python.mistune-html` -> `webob.Response`                                                                                   |
| 26  | sanitizer | `mistune.safe_entity`                                 | qualified Python spelling | `return(0); arity=1` | HTML text only; `ext13.python.mistune-entity` -> `webob.Response`                                                                                 |
| 27  | sanitizer | `django.template.defaultfilters.escape_filter`        | qualified Python spelling | `return(0); arity=1` | HTML text only; `ext13.python.django-filter-html` -> `webob.Response`                                                                             |
| 28  | sanitizer | `ldap3.utils.conv.escape_filter_chars`                | qualified Python spelling | `return(0); arity=1` | LDAP assertion value only; `ext13.python.ldap-filter` -> `ldap_connection.search`                                                                 |
| 29  | sanitizer | `ldap3.utils.dn.escape_rdn`                           | qualified Python spelling | `return(0); arity=1` | One LDAP RDN value only; `ext13.python.ldap-rdn` -> `ldap_connection.modify_dn`                                                                   |
| 30  | sanitizer | `django.utils.html.escapejs`                          | qualified Python spelling | `return(0); arity=1` | Single or double quoted JavaScript string only; `ext13.python.django-js-string` -> `js2py.eval_js`                                                |

### Java (30 rules)

| #   | Kind      | Signature                | Receiver type                                                      | Selected value       | Context / local ID                                                                                                                                                         |
| --- | --------- | ------------------------ | ------------------------------------------------------------------ | -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | source    | `bodyAsBytes`            | `io.javalin.http.Context`                                          | `return`             | Javalin HTTP body bytes                                                                                                                                                    |
| 2   | source    | `getRequestPath`         | `io.undertow.server.HttpServerExchange`                            | `return`             | Undertow HTTP request path                                                                                                                                                 |
| 3   | source    | `getRawQuery`            | `java.net.URI`                                                     | `return`             | Raw HTTP URI query                                                                                                                                                         |
| 4   | source    | `getStringValue`         | `com.google.protobuf.Value`                                        | `return`             | Protobuf RPC string value                                                                                                                                                  |
| 5   | source    | `getText`                | `jakarta.jms.TextMessage`                                          | `return`             | Jakarta JMS text message                                                                                                                                                   |
| 6   | source    | `value`                  | `org.apache.kafka.clients.consumer.ConsumerRecord`                 | `return`             | Kafka consumer record payload                                                                                                                                              |
| 7   | sink      | `nativeSQL`              | `java.sql.Connection`                                              | `0`                  | SQL text conversion boundary; `JavaSQLText`                                                                                                                                |
| 8   | sink      | `sqlQuery`               | `io.ebean.Database`                                                | `0`                  | Ebean native SQL; `JavaORMQuery`                                                                                                                                           |
| 9   | sink      | `sqlUpdate`              | `io.ebean.Database`                                                | `0`                  | Ebean native update; `JavaORMUpdate`                                                                                                                                       |
| 10  | sink      | `queryForRowSet`         | `org.springframework.jdbc.core.JdbcTemplate`                       | `0`                  | JDBC SQL text; `JavaSQLQuery`                                                                                                                                              |
| 11  | sink      | `evaluateString`         | `org.mozilla.javascript.Context`                                   | `1`                  | Quoted JavaScript string content; `JavaJavaScriptString`; tags: `ext13.java.owasp-js`, `ext13.java.owasp-js-block`, `ext13.java.owasp-js-attribute`, `ext13.java.esapi-js` |
| 12  | sink      | `compileFunction`        | `org.mozilla.javascript.Context`                                   | `1`                  | JavaScript function source; `JavaJavaScriptFunction`                                                                                                                       |
| 13  | sink      | `readSymbolicLink`       | `java.nio.file.Files`                                              | `0`                  | Symbolic link path; `JavaFilesystemPath`                                                                                                                                   |
| 14  | sink      | `setAttribute`           | `java.nio.file.Files`                                              | `0`                  | Filesystem attribute target; `JavaFilesystemPath`                                                                                                                          |
| 15  | sink      | `newByteChannel`         | `java.nio.file.Files`                                              | `0`                  | Filesystem channel path; `JavaFilesystemPath`                                                                                                                              |
| 16  | sink      | `putArchiveEntry`        | `org.apache.commons.compress.archivers.zip.ZipArchiveOutputStream` | `0`                  | Archive output entry name; review boundary; `JavaArchiveEntryName`                                                                                                         |
| 17  | sink      | `expand`                 | `org.apache.commons.compress.archivers.examples.Expander`          | `1`                  | Archive extraction destination; `JavaArchiveDestination`                                                                                                                   |
| 18  | sink      | `execForLines`           | `cn.hutool.core.util.RuntimeUtil`                                  | `0`                  | Executable or command selection; `JavaExecutableSelection`                                                                                                                 |
| 19  | sink      | `execForStr`             | `cn.hutool.core.util.RuntimeUtil`                                  | `0`                  | Executable or command selection; `JavaExecutableSelection`                                                                                                                 |
| 20  | sink      | `inlineTemplate`         | `org.jtwig.JtwigTemplate`                                          | `0`                  | Jtwig template source; `JavaTemplateStructure`                                                                                                                             |
| 21  | sink      | `searchForObject`        | `org.springframework.ldap.core.LdapTemplate`                       | `1`                  | LDAP assertion value; `JavaLDAPFilterValue`; tags: `ext13.java.esapi-ldap`                                                                                                 |
| 22  | sink      | `lookupContext`          | `org.springframework.ldap.core.LdapTemplate`                       | `0`                  | LDAP DN value; `JavaLDAPNameValue`; tags: `ext13.java.spring-ldap-name`                                                                                                    |
| 23  | sink      | `getAttributes`          | `javax.naming.directory.DirContext`                                | `0`                  | LDAP DN value; `JavaLDAPNameValue`                                                                                                                                         |
| 24  | sink      | `newTemplates`           | `javax.xml.transform.TransformerFactory`                           | `0`                  | XSLT stylesheet source; `JavaXSLTStructure`                                                                                                                                |
| 25  | sanitizer | `forJavaScript`          | `org.owasp.encoder.Encode`                                         | `return(0); arity=1` | Quoted JavaScript string only; `ext13.java.owasp-js` -> `evaluateString`                                                                                                   |
| 26  | sanitizer | `forJavaScriptBlock`     | `org.owasp.encoder.Encode`                                         | `return(0); arity=1` | Quoted JavaScript string in script block; `ext13.java.owasp-js-block` -> `evaluateString`                                                                                  |
| 27  | sanitizer | `forJavaScriptAttribute` | `org.owasp.encoder.Encode`                                         | `return(0); arity=1` | Quoted JavaScript string in event handler; `ext13.java.owasp-js-attribute` -> `evaluateString`                                                                             |
| 28  | sanitizer | `encodeForJavaScript`    | `org.owasp.esapi.Encoder`                                          | `return(0); arity=1` | Quoted JavaScript string only; `ext13.java.esapi-js` -> `evaluateString`                                                                                                   |
| 29  | sanitizer | `encodeForLDAP`          | `org.owasp.esapi.Encoder`                                          | `return(0); arity=1` | LDAP assertion value only; `ext13.java.esapi-ldap` -> `searchForObject`                                                                                                    |
| 30  | sanitizer | `nameEncode`             | `org.springframework.ldap.support.LdapEncoder`                     | `return(0); arity=1` | One LDAP DN value only; not JNDI; `ext13.java.spring-ldap-name` -> `lookupContext`                                                                                         |

## Contextual sanitizer behavior

The HTML rules attach tags only at `webob.Response` used for HTML text. Python LDAP filter escaping is linked only to the value embedded in `(cn=...)`; RDN escaping is linked only to the value embedded in `cn=...` for `modify_dn`. Java LDAP filter and DN-value encoders have separate sink links. `nameEncode` does not validate JNDI names or destinations. The JavaScript fixtures embed encoded values between ordinary quote delimiters in a fixed script; these encoders do not validate a complete program, template, shell command, SQL statement, or URL.

The baseline SARIF printer retains sanitized taint flows as `level: "error"` findings and adds `matchedSanitizerTags`, serialized as a JSON string. Therefore sanitizer removal preserves the number of findings while removing exactly six contextual tags per language. Reusing those return values at SQL sinks, ignoring a sanitizer return, using the wrong receiver or qualifier, or calling an excluded arity remains unmitigated. Constants, overwritten values, clean sanitizer arguments, and unselected arguments produce no findings.

API references: [Mistune utilities](https://mistune.lepture.com/en/v3/api.html), [ldap3 filter conversion](https://ldap3.readthedocs.io/en/latest/conv.html), [OWASP Java Encoder](https://owasp.org/projects/java-encoder), [Spring LDAP name encoding](https://docs.spring.io/spring-ldap/reference/api/java/org/springframework/ldap/support/LdapEncoder.html), [Spring LDAP operations](https://docs.spring.io/spring-ldap/docs/current/api/org/springframework/ldap/core/LdapTemplate.html), and [Jtwig template construction](https://jtwig.gitbooks.io/jtwig-reference-manual/content/engine/index.html).

## Manifest-driven global deduplication

The audit enumerates the base tree with `git ls-tree -r --name-only -z <base>` and reads every tracked baseline JSON, including configuration test fixtures. It reads the external manifest dynamically, enumerates every commit's added or modified JSON with `git diff-tree`, then reads each version with `git -C <repository> show <commit>:<file>`. The manifest's `files` list is not used as a filter. No prior PR is selected by a hard-coded whitelist.

At verification the manifest contained exactly 70 commits. The baseline contributed 554 JSON files, of which 553 parse as JSON; one intentionally malformed parser fixture is counted and ignored. The 70 commits contributed another 148 JSON versions. Together these contain 100 rule-bearing file versions and 3,497 historical rule records, yielding 3,560 distinct conservative identity projections. These records include inherited repetitions in the historical packs: the guarantee is zero intersections introduced by PR71, plus zero internal PR71 collisions.

The independent projections are `(kind, fsig)`, `(calleeType, fsig)` with absent and empty receivers normalized identically, `(source, path)`, and sanitizer `id`. They are serialized as JSON tuples, so separators inside signatures cannot hide collisions. The 60 new rules yield 132 unique projections: 120 signature projections and 12 sanitizer IDs. All have zero historical intersections.

| Universe                  | JSON versions inspected | Rule-bearing versions | Rule records |
| ------------------------- | ----------------------: | --------------------: | -----------: |
| Baseline, including tests |                     554 |                    22 |        1,417 |
| All 70 manifest commits   |                     148 |                    78 |        2,080 |
| Historical total          |                     702 |                   100 |        3,497 |
| PR71 additions            |                       2 |                     2 |           60 |

The test embeds a losslessly compressed portable snapshot of all 71 references, including per-file receipts and all identity keys. Its decompressed SHA-256 and semantic inventory digest are verified. With no manifest available, this snapshot preserves full 70-PR coverage. A present manifest requires live history, all known commits, matching per-reference coverage and semantic digests, and all snapshot identities. An incomplete live workspace fails. `YASA_REQUIRE_ALL_REFERENCES=1` also rejects snapshot fallback.

Portable inventory SHA-256: `1c1523537c19530135f39fc421aa0b0ca025a6fe6e896066993000d4116bbebf`. Manifest SHA-256 at capture: `dfa647a42f2737f86f9a3617c69ba0ba65c1449ebffdbe0221b6a95e5d07961b`.

### Coverage receipts for all 70 PRs

Zero-JSON commits remain in the audit. The labels derive from the manifest worktree suffix, including the exceptional `subagent-pr10` path.

| Reference | Commit         | JSONs | Rule files | Rule records |
| --------- | -------------- | ----: | ---------: | -----------: |
| baseline  | `eb812a9abfc8` |   554 |         22 |         1417 |
| PR1       | `ed4c09679717` |     0 |          0 |            0 |
| PR2       | `4cc097e22e5a` |     0 |          0 |            0 |
| PR3       | `4e0e8e978775` |     4 |          2 |          213 |
| PR4       | `1ca2046aec2d` |     3 |          1 |           27 |
| PR5       | `85338611745e` |     0 |          0 |            0 |
| PR6       | `126f777c7fc2` |     3 |          3 |          328 |
| PR7       | `0aa4fdd45c9e` |     0 |          0 |            0 |
| PR8       | `69d7a1f4679f` |     3 |          1 |           20 |
| PR9       | `57b3f00890ef` |     3 |          1 |           32 |
| PR10      | `4fd1e6402d12` |     3 |          1 |           64 |
| PR11      | `0282300ec01e` |     3 |          1 |           10 |
| PR12      | `f9e1201dd158` |     3 |          1 |           12 |
| PR13      | `6a9696de748f` |     3 |          1 |           27 |
| PR14      | `a6b34f0aa96a` |     3 |          1 |           33 |
| PR15      | `4623eac52b47` |     3 |          1 |           24 |
| PR16      | `ce15ea06242d` |     3 |          1 |            4 |
| PR17      | `4d8bf7665b14` |     0 |          0 |            0 |
| PR18      | `db9c4cd6d317` |     0 |          0 |            0 |
| PR19      | `9832f63f9187` |     0 |          0 |            0 |
| PR20      | `a5ae9741a00d` |     3 |          1 |           26 |
| PR21      | `3e2d3a73cf7c` |     3 |          1 |           27 |
| PR22      | `57bdb25d61de` |     3 |          1 |           18 |
| PR23      | `af7b544e933a` |     3 |          1 |           26 |
| PR24      | `228169bf5046` |     3 |          1 |           17 |
| PR25      | `6ad80f059884` |     3 |          1 |           24 |
| PR26      | `dfead2ac0c07` |     3 |          1 |           26 |
| PR27      | `431db511f31d` |     3 |          1 |           33 |
| PR28      | `61c250483d3a` |     3 |          1 |           22 |
| PR29      | `96f1544eb6a2` |     3 |          3 |           57 |
| PR30      | `ac10bda278b1` |     2 |          1 |            9 |
| PR31      | `6a86252a79a9` |     2 |          1 |           17 |
| PR32      | `326b99748604` |     2 |          1 |           28 |
| PR33      | `767288bd2e96` |     2 |          1 |            8 |
| PR34      | `626b902a3601` |     2 |          1 |            9 |
| PR35      | `b1e213051f84` |     2 |          1 |            5 |
| PR36      | `cfba1efb5291` |     4 |          4 |           60 |
| PR37      | `a1d2ff435f2a` |     2 |          1 |           19 |
| PR38      | `8ac36879bd36` |     2 |          1 |           25 |
| PR39      | `cbc657a57ba8` |     2 |          1 |           22 |
| PR40      | `b1b8e426bf72` |     2 |          1 |           18 |
| PR41      | `c6107d28e812` |     2 |          1 |           18 |
| PR42      | `54f55a7c2019` |     2 |          1 |           11 |
| PR43      | `14802155f700` |     4 |          4 |           60 |
| PR44      | `d294c84ab6a4` |     2 |          1 |           19 |
| PR45      | `05c2b0aa8db9` |     2 |          1 |           11 |
| PR46      | `e4882a79e5c8` |     0 |          0 |            0 |
| PR47      | `f87bc04ee61f` |     0 |          0 |            0 |
| PR48      | `07976609aab5` |     2 |          1 |           30 |
| PR49      | `e2fd9cc0bb56` |     2 |          1 |           17 |
| PR50      | `1f1a589b6508` |     2 |          1 |           21 |
| PR51      | `369b6d2c11d7` |     4 |          4 |           60 |
| PR52      | `805b2f65fce8` |     2 |          1 |           19 |
| PR53      | `8d522a11fa38` |     2 |          0 |            0 |
| PR54      | `3e32da2e414e` |     2 |          1 |            5 |
| PR55      | `66d8ca51fd2f` |     4 |          4 |           60 |
| PR56      | `7ea438c41778` |     2 |          0 |            0 |
| PR57      | `e1d56db2cbf4` |     2 |          0 |            0 |
| PR58      | `7f2b9d349a4a` |     3 |          1 |           17 |
| PR59      | `1a34e32914be` |     2 |          1 |           22 |
| PR60      | `3b7aaabd2a94` |     2 |          0 |            0 |
| PR61      | `c2ea5264d62a` |     2 |          2 |           60 |
| PR62      | `2a5b7f671ea6` |     2 |          2 |           60 |
| PR63      | `1126f52745f3` |     2 |          2 |           60 |
| PR64      | `916f091c02c5` |     2 |          2 |           60 |
| PR65      | `077ea1c51eac` |     2 |          2 |           60 |
| PR66      | `56b2a2a7ea91` |     2 |          2 |           60 |
| PR67      | `522606af9144` |     0 |          0 |            0 |
| PR68      | `9aed0af286e9` |     0 |          0 |            0 |
| PR69      | `b7cf76760af2` |     0 |          0 |            0 |
| PR70      | `d7115b3e0e1e` |     2 |          2 |           60 |

## Measured end-to-end results

The test creates one file and one explicit custom entrypoint per case, then starts three fresh YASA CLI processes per language: delivered rules, sources removed, and sanitizers removed. Every command passes `--report <dir>` and `--workerCount 1`. The diagnostic scan summary must contain the exact entrypoint count. Nonempty reports must identify SARIF 2.1.0, one run, exact result counts, exact sink lines and attributes, source-to-sink snippets, and exact contextual tag IDs. The baseline omits a SARIF file when there are no findings, so the zero-source scan requires a completed scan summary reporting zero instead.

| Measurement                                | Windows Java / JavaAnalyzer | WSL Python / PythonAnalyzer |
| ------------------------------------------ | --------------------------: | --------------------------: |
| Fixture files / entrypoints per scan       |                          70 |                          71 |
| Production findings                        |                          43 |                          44 |
| Findings after source removal              |                           0 |                           0 |
| Findings after sanitizer removal           |                          43 |                          44 |
| Production flows with exact contextual tag |                           6 |                           6 |
| Clean controls per scan                    |                          27 |                          27 |
| Findings in clean controls                 |                           0 |                           0 |
| Passing tests in platform run              |                         255 |                         256 |

Both platform runs include the schema, registered-checker, global-audit, portable-snapshot, and production-loader checks for both packs. Only the real CLI suite is selected by `YASA_EXT13_LANGUAGE`. Missing parsers, missing entrypoints, errors in CLI output, mismatched locations, unexpected tags, or nonzero clean findings fail the run.

## Reproduction

Run from the PR71 checkout with its dependencies available. Standard engine installation instructions apply. No registry or engine file needs editing. On Windows Node v26, invoke Mocha through its programmatic API.

```powershell
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
$env:YASA_REQUIRE_ALL_REFERENCES = "1"
$env:YASA_EXT13_LANGUAGE = "java"
node --require tsx/cjs -e "const Mocha=require('mocha'); const m=new Mocha({timeout:900000}); m.addFile('test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch13.ts'); m.run(n=>{process.exitCode=n?1:0});"
npx.cmd prettier --check resource/example-rule-config/rule_config_python_extended_ext13.json resource/example-rule-config/rule_config_java_extended_ext13.json test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch13.ts docs/guide/extended-python-java-ruleconfigs-batch13.md
```

### WSL Python with an isolated temporary tmpfs

The local gate used WSL Ubuntu 24.04 as root, Linux Node v22.14.0, a real `uast4py` executable, and a previously provisioned Linux tooling archive. Set `YASA_LINUX_RUNTIME_ARCHIVE` to an accessible gzip tar containing `tools/node`, `tools/esbuild`, `tools/uast4py`, and the Linux `node_modules` tree. Its tooling can be reused; source and rule files are always copied from this checkout. `NODE_PATH` explicitly points to the shared `YASA-Engine/node_modules`. The local gate also SHA-256 checked all 339 copied input files before execution.

Save the following script under the checkout's ignored `logs/pr71-validation-artifacts/`, then invoke it with `wsl -u root -- bash <WSL-script-path>`. `YASA_LINUX_RUNTIME_ARCHIVE` must be visible to that WSL process. All fixture and report files stay inside the private tmpfs until the EXIT trap copies the evidence and unmounts it.

```bash
#!/usr/bin/env bash
set -euo pipefail
checkout="$(cd "$(dirname "$0")/../.." && pwd)"
artifacts="$checkout/logs/pr71-validation-artifacts"
track="$(cd "$checkout/../.." && pwd)"
: "${YASA_LINUX_RUNTIME_ARCHIVE:?Set the Linux tooling archive path}"
mkdir -p "$artifacts"
runtime="$(mktemp -d "$artifacts/tmpfs.XXXXXX")"
mounted=0
cleanup() {
  result=$?
  trap - EXIT HUP INT TERM
  set +e
  cd "$checkout"
  if [ "$mounted" = 1 ]; then
    tar -czf "$artifacts/wsl-reports.tar.gz" -C "$runtime" logs/pr71-validation-artifacts
    if [ "$?" != 0 ]; then result=125; fi
    umount "$runtime"
    if [ "$?" != 0 ] || mountpoint -q "$runtime"; then exit 126; fi
  fi
  rmdir "$runtime"
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' HUP TERM
mount -t tmpfs -o size=1536m pr71-validation "$runtime"
mounted=1
tar -xzf "$YASA_LINUX_RUNTIME_ARCHIVE" -C "$runtime" node_modules tools
cd "$checkout"
tar -cf - src resource package.json tsconfig.json test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch13.ts | tar -xf - -C "$runtime"
cd "$runtime"
chmod +x tools/node tools/esbuild tools/uast4py
export PATH="$runtime/tools:$PATH"
export TMPDIR="$runtime/tmp"
export ESBUILD_BINARY_PATH="$runtime/tools/esbuild"
export YASA_UAST4PY="$runtime/tools/uast4py"
export NODE_PATH="$track/YASA-Engine/node_modules"
export YASA_BASELINE_ROOT="$track/worktrees/baseline"
export YASA_PR71_REPOSITORY="$track/YASA-Engine"
export YASA_PR71_MANIFEST="$track/pr-deliverables/GIT_MANIFEST.json"
export GIT_DIR="$track/YASA-Engine/.git"
export YASA_REQUIRE_ALL_REFERENCES=1
export YASA_EXT13_LANGUAGE=python
mkdir -p "$TMPDIR"
node --require tsx/cjs -e "const Mocha=require('mocha'); const m=new Mocha({timeout:900000}); m.addFile('test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch13.ts'); m.run(n=>{process.exitCode=n?1:0});"
```

For a standalone checkout without the external manifest/history, omit `YASA_REQUIRE_ALL_REFERENCES` and the external history variables to exercise the full portable snapshot. On native Linux, set `YASA_UAST4PY` to its real parser path and select `YASA_EXT13_LANGUAGE=python` with the same Mocha command.

### Individual CLI scan

The regression suite writes `rules.json`, `cli.json`, `command.json`, `cli.log`, diagnostic summaries, and SARIF results to ignored `logs/pr71-validation-artifacts/<language>-*/<variant>/`. Reproduce a recorded scan with the exact arguments in `command.json`. The effective CLI shape is:

```text
node --require tsx/cjs <checkout>/src/main.ts --configFilePath <variant>/cli.json --ruleConfigFile <variant>/rules.json --entrypointMode ONLY_CUSTOM --report <variant> --workerCount 1 --intermediate-dir <variant>/intermediate <project>
```

For Python append `--uastSDKPath <real-uast4py-path>`. `cli.json` enables only the registered language checker and `sanitizer`, disables default rules, and chooses the real language analyzer. `rules.json` contains the delivered pack plus fixture entrypoints, with only the named removal in each ablation. A source-removal scan keeps every configured entrypoint and every sink; a sanitizer-removal scan keeps all source, sink, and ID-reference definitions, but removes the sanitizer definitions to isolate their tag effect.

## Delivery checks

`npx tsc --noEmit`, `npx tsc -p tsconfig.change-impact.json --noEmit`, the dedicated strict typecheck of the new test, programmatic Mocha on Windows and WSL, and Prettier over all four additions pass. Windows records 255/255 passing tests; WSL records 256/256. A separate no-manifest/no-baseline run records 184/184 portable schema/audit/loader tests. The WSL EXIT trap confirms the private tmpfs was unmounted.

Only the two packs, this guide, and the regression test are tracked additions. No existing source, registry, manifest, or checker-pack file is changed. Validation helpers, logs, generated fixtures, and reports remain in ignored `logs/pr71-validation-artifacts`. Remove the local dependency junction and any root `report/` before committing.
