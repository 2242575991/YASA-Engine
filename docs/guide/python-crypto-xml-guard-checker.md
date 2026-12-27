# Python crypto and XML guard checker

`taint_flow_python_crypto_xml_guard` is an opt-in Python UAST security-policy checker. It reports disabled TLS verification (CWE-295), JWT verification-policy bypasses (CWE-347), XML parser hardening gaps (CWE-611), weak security hashes (CWE-328), and legacy ciphers or AES ECB (CWE-327).

## Architecture

The checker runs at `triggerAtStartOfAnalyze` over the registered Python UASTs retained in `fileManager[*].astNode`, with `pyAstParseManager` as a fallback. Project preprocessing clears the latter before this hook, so relying on it alone would miss project scans. Overlapping trees are scanned once per filename. The checker visits module code and syntactic function bodies without running Python or depending on symbolic entrypoint discovery. Library identities come from UAST imports, including renamed imports, imported members, local callable aliases, and known client/context factories. An unrelated object's `get`, `decode`, or `new` method does not establish library identity.

The local abstract environment tracks literal values, import paths, client/parser instances, lists, dictionaries, and unverified JWT values. Assignments preserve aliases; branch environments are cloned with alias relationships intact and merged as alternatives. A safe guard must hold for every known alternative. Unknown JWT verification flags or options cannot establish enabled signature verification. Function parameters and locally assigned names shadow outer imports. Each file has a fresh environment. All syntactic function bodies are checked, including functions without discovered framework entrypoints; there is no finding-count cap.

`cryptoXmlRules` is loaded per checker instance from `--ruleConfigFile`, or from an identical built-in fallback. A matching entry has `checkerIds`, plus rules containing `id`, `family`, `cwe`, `message`, and exact canonical `calls`. Explicit empty configurations disable these rules. Invalid rules or duplicate IDs fail loading. The checker uses the existing `taintflow` SARIF writer; rule and CWE metadata appear in `sinkInfo`, `sinkAttribute`, and the finding description. It does not change shared analysis, output, or checker-pack code.

## Sink and guard matrix

| Family | Reported patterns                                                                                                                                                                                                                                                                                                                                         | Safe patterns                                                                                                                                 |
| ------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| TLS    | Requests `get/post/put/delete/request` and proven `Session` methods with `verify=False`; HTTPX `get/post/Client/AsyncClient` with `verify=False`; aiohttp `ClientSession`/proven session methods with `ssl=False`; `ssl._create_unverified_context`; assignments of `False` to proven SSL contexts' `check_hostname`, or `ssl.CERT_NONE` to `verify_mode` | Default TLS verification, `verify=True`, constant CA bundle paths; boolean aliases are followed                                               |
| JWT    | `jwt.decode` without a nonempty constant algorithm list/tuple, unknown algorithms, mixed case-insensitive `none`, legacy `verify=False`, or `options["verify_signature"]=False`; unverified headers used in conditions or recognized authorization operations                                                                                             | An explicit nonempty constant list such as `["RS256"]`, with signature verification enabled; a standalone header inspection is allowed        |
| XML    | Legacy-risk `lxml.etree.XMLParser` configuration, including defaults, `resolve_entities=True`, or `no_network=False`; untrusted `lxml.etree.parse/fromstring` without a proven hardened parser; untrusted `xml.sax.parseString`, `xml.dom.pulldom.parseString`, `xml.etree.ElementTree.fromstring/parse`                                                  | `defusedxml` APIs; lxml parser with `resolve_entities=False, no_network=True` and omitted/false `load_dtd`; fixed inline XML for parsing APIs |
| Hash   | `hashlib.md5/sha1` and `hashlib.new("md5"/"sha1")` without a definite non-security exemption                                                                                                                                                                                                                                                              | `usedforsecurity=False`, including proven aliases; SHA-256 and other unlisted hashes                                                          |
| Cipher | `Crypto.Cipher.DES/ARC4/Blowfish.new`; `AES.new(..., AES.MODE_ECB)` or its numeric mode alias                                                                                                                                                                                                                                                             | `AES.MODE_GCM` and other unlisted modes                                                                                                       |

An unsafe lxml parser constructor and its later unsafe parsing operation are distinct findings. XML filenames identify external contents, so a constant filename passed to `parse` does not establish trusted XML. Authorization uses include conditions and calls or returns named `authorize`, `is_authorized`, `has_permission`, `allow_access`, or `grant_access`. Local JWT dictionary assignments and list `append`/dictionary `update` mutations are tracked.

## CLI

From a development checkout with the Python UAST SDK installed:

```sh
npx tsx src/main.ts /path/to/python-project \
  --analyzer PythonAnalyzer \
  --checkerIds taint_flow_python_crypto_xml_guard \
  --uastSDKPath /path/to/sdk \
  --report /path/to/report
```

To use the example rules, add:

```sh
--ruleConfigFile resource/example-rule-config/rule_config_python_crypto_xml_guard.json
```

The output is SARIF 2.1.0 at `report.sarif`. No checker pack is modified; select this checker explicitly.

## Validation

Portable Windows/Linux unit tests use UAST fixtures and the native SARIF converter, with no Python binary or WSL dependency:

```sh
npx mocha --require tsx/cjs test/python/test-python-crypto-xml-guard-checker.ts
```

Run the same suite under WSL/Linux with the live integration enabled and the pinned YASA-UAST v0.2.22 SDK (`uast4py` under the SDK directory):

```sh
YASA_CRYPTO_XML_LIVE=1 UAST_SDK_PATH=/path/to/sdk \
  npx mocha --require tsx/cjs test/python/test-python-crypto-xml-guard-checker.ts
```

On a slow Windows-mounted WSL checkout, build once with `npx tsc` and also set `YASA_CRYPTO_XML_CLI_ENTRY=dist/main.js` to validate the compiled production CLI. The default integration entry is `src/main.ts`; both entries use the same checker registration, parser, rule loader, and SARIF writer.

The live suite generates inert Python source, invokes the actual engine CLI twice, checks every expected finding location and CWE, checks safe examples produce no findings, and compares the complete fallback/configured SARIF documents with strict deep equality. It does not normalize away locations, hashes, or metadata. Logs, generated source, and reports stay under ignored `logs/pr53-validation-artifacts`.

## Conservative boundaries

This is a local structural policy analysis, not an interprocedural taint or path-feasibility proof. Unknown XML values are treated as potentially untrusted; fixed inline literals are trusted. Unknown TLS settings alone do not prove `False`. Unknown JWT algorithm lists cannot establish a safe allowlist. Findings include unreachable syntactic branches. Dynamic imports, reflection, arbitrary helper summaries, cross-file aliases, runtime monkeypatching, custom authorization names, and complex container mutations are outside the model. A library import's actual installed package identity is not resolved.

The lxml policy deliberately accommodates older versions with less restrictive defaults; it is not an assertion about every installed lxml version. Standard-library XML results identify a request to harden parsing of untrusted input; actual external-entity behavior depends on the parser/version and these findings do not prove exploitable XXE. Similarly, an omitted JWT algorithm list may already be rejected at runtime by the installed JWT library. No exploitability or cryptanalytic claim is made by these policy findings.
