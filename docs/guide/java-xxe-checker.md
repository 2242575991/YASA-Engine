# Guard-aware Java XXE checker

`taint_flow_java_xxe` reports untrusted input flowing to XML APIs that may resolve external entities (CWE-611). Enable it explicitly; existing default checker packs are unchanged.

From a clean checkout with dependencies installed:

```sh
node -r ./node_modules/tsx/dist/cjs/index.cjs src/main.ts \
  --sourcePath /path/to/java/project --language java --workerCount 0 \
  --checkerPackIds taint-flow-java-xxe \
  --ruleConfigFile resource/example-rule-config/rule_config_java_xxe.json \
  --report ./report/java-xxe
```

The checker also supplies built-in sink rules when selected alone:

```sh
node -r ./node_modules/tsx/dist/cjs/index.cjs src/main.ts \
  --sourcePath /path/to/java/project --language java --workerCount 0 \
  --checkerIds taint_flow_java_xxe --report ./report/java-xxe
```

Findings use `JavaXXE,CWE-611` sink attributes and the existing Java taint code-flow output. A report establishes a static input-to-XML flow without a recognized hardening proof; it does not demonstrate runtime exploitation or determine a provider's defaults.

## Inputs and XML APIs

In ordinary entrypoint modes, the checker collects callgraph/file entrypoints and public methods, including utilities with incoming callgraph edges. Public `String`, `InputStream`, `Reader`, `File`, `URL`, `Source`, and `InputSource` parameters are assumed untrusted inputs. This broad utility assumption is useful for library review and can produce findings for internally trusted public APIs. Servlet `doGet`, `doPost`, and `service` methods are also collected, including protected methods. Typed `javax.servlet` and `jakarta.servlet` request getters (`getParameter`, `getParameterValues`, `getInputStream`, `getReader`, `getHeader`) supply input sources.

Payload taint propagates through the existing Java engine, including private helper arguments and return values. The checker explicitly preserves input through `StringReader`, `ByteArrayInputStream`, `InputSource`, and `StreamSource` construction. Imported, wildcard-imported, and fully qualified XML API names are recognized; a same-named local parser class is not a library sink.

| API family | Sink methods                                                          |
| ---------- | --------------------------------------------------------------------- |
| DOM        | `javax.xml.parsers.DocumentBuilder.parse`                             |
| SAX        | `javax.xml.parsers.SAXParser.parse`                                   |
| StAX       | `XMLInputFactory.createXMLStreamReader`, `createXMLEventReader`       |
| XSLT       | `TransformerFactory.newTransformer`, `Transformer.transform`          |
| Validation | `SchemaFactory.newSchema`, `Validator.validate`                       |
| dom4j      | `org.dom4j.io.SAXReader.read`                                         |
| JDOM       | `org.jdom.input.SAXBuilder.build`, `org.jdom2.input.SAXBuilder.build` |
| SAX reader | `org.xml.sax.XMLReader.parse`                                         |

The XML input is argument zero. StAX overloads also examine argument one. No-argument schema/transformer creation alone is not an input sink. Result destinations and SAX callback handlers are not XML input arguments.

## Recognized hardening

The checker performs a forward must-analysis within each method. A setting must apply to the same object and dominate the XML operation. Aliases share configuration. `newDocumentBuilder`, `newSAXParser`, transformer/template creation, schema creation, and validator creation snapshot their producer's settings. Later factory changes do not retroactively harden or weaken an already created parser.

For DOM/SAX factories and supported third-party XML readers/builders, either of these feature configurations establishes a proof:

- `http://apache.org/xml/features/disallow-doctype-decl` set to the boolean `true`.
- All three features set to the boolean `false`: `http://xml.org/sax/features/external-general-entities`, `http://xml.org/sax/features/external-parameter-entities`, and `http://apache.org/xml/features/nonvalidating/load-external-dtd`.

External-access restrictions are recognized through the applicable JAXP setter:

- `DocumentBuilderFactory.setAttribute`: both `XMLConstants.ACCESS_EXTERNAL_DTD` and `ACCESS_EXTERNAL_SCHEMA` equal `""`.
- `TransformerFactory.setAttribute`: both `ACCESS_EXTERNAL_DTD` and `ACCESS_EXTERNAL_STYLESHEET` equal `""`.
- `SchemaFactory`, `Validator`, `SAXParser`, and `XMLReader` `setProperty`: both `ACCESS_EXTERNAL_DTD` and `ACCESS_EXTERNAL_SCHEMA` equal `""`.

For `XMLInputFactory`, `setProperty(XMLInputFactory.SUPPORT_DTD, false)` establishes a proof. Setting `IS_SUPPORTING_EXTERNAL_ENTITIES` to false is also recognized, but does not suffice without disabling DTD support. The equivalent literal property names `javax.xml.stream.supportDTD` and `javax.xml.stream.isSupportingExternalEntities`, literal JAXP access-property URIs, and `Boolean.FALSE` are supported.

For example:

```java
DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
DocumentBuilder parser = factory.newDocumentBuilder();
parser.parse(new InputSource(new StringReader(xml)));
```

The checker retains findings for wrong-instance settings, settings after parsing or parser creation, factory reassignment, reverted or unknown feature values, optional hardening branches, incomplete feature/attribute pairs, and `FEATURE_SECURE_PROCESSING` alone. If a configuration exception is caught and parsing can continue, hardening is not assumed to have succeeded. Identical effective settings in both branches survive a join.

## Custom entrypoints

Use `--entrypointMode ONLY_CUSTOM` to disable automatic public-method entrypoints and parameter sources. Declare inputs explicitly in the rule file; built-in typed Servlet getter sources remain available. For example:

```json
[
  {
    "checkerIds": ["taint_flow_java_xxe"],
    "entrypoints": [
      {
        "packageName": "example.XmlService",
        "functionName": "consume",
        "filePath": "/example/XmlService.java"
      }
    ],
    "sources": {
      "TaintSource": [
        {
          "path": "xml",
          "scopeFunc": "consume",
          "scopeFile": "/example/XmlService.java"
        }
      ]
    }
  }
]
```

Omitting `sinks` uses the built-in XML sinks. An explicit `sinks` section replaces them. Existing custom source rules and sanitizer IDs use the normal Java rule machinery.

## Scope and limitations

Guard proofs are intraprocedural and limited to the modeled setters, literal/imported constants, local aliases, and factory products. Factory initialization in constructors, settings applied by helper methods, reflection, dependency injection, arbitrary custom subclasses, provider-specific properties, custom entity resolvers, and system properties do not establish hardening proofs. Unknown calls receiving a factory can invalidate its configuration proof. Loop back edges and unsupported multi-way control flow conservatively discard inherited proofs, so some hardened programs can still be reported. The check does not replace provider-specific runtime testing.

Taint reachability and helper propagation retain the existing Java analyzer's resolution and pruning limits. This checker does not add XML APIs to the default packs or change shared Java taint behavior.

## Verification

```sh
npm ci
node node_modules/typescript/bin/tsc --noEmit
node node_modules/typescript/bin/tsc -p tsconfig.change-impact.json
node -r ./node_modules/tsx/dist/cjs/index.cjs -e "const Mocha = require('mocha'); const m = new Mocha({reporter:'spec'}); m.addFile('test/java/test-java-xxe-checker.ts'); m.run(f => { process.exitCode = f ? 1 : 0; });"
```

The Mocha suite runs actual CLI scans of synthetic Java fixtures, checks SARIF input-to-sink code flows for all eight API families, exercises configured and standalone built-in modes, verifies custom entrypoint isolation, and includes hardened and ineffective-guard controls. Set `YASA_XXE_TEST_OUTPUT` to retain scan inputs, logs, and reports for inspection; otherwise temporary outputs are removed after the suite. No fixture performs XML parsing or network access at runtime.
