# Guard-aware Java deserialization checker

`taint_flow_java_deser_guard` detects tainted input reaching Java deserialization APIs (CWE-502). Enable the separate `taint-flow-java-deser-guard` pack explicitly. Existing Java packs and their findings are unchanged.

```sh
node -r ./node_modules/tsx/dist/cjs/index.cjs src/main.ts /path/to/java/project \
  --language java --analyzer JavaAnalyzer \
  --checkerPackIds taint-flow-java-deser-guard \
  --ruleConfigFile resource/example-rule-config/rule_config_java_deser_guard.json \
  --report ./report/java-deser
```

The checker also contains fallback sink rules, so selecting the pack does not require the example rule file. It reuses Java main/Spring/custom entrypoint collection, `JAVA_INPUT` taint propagation, and the normal finding/trace output pipeline. Default sources include servlet request parameter, header, input stream, and reader returns. Custom sources and entrypoints use the existing Java rule schema. Explicitly supplied sink configuration replaces the fallback sink set.

| API                                                         | Taint inspected                                |
| ----------------------------------------------------------- | ---------------------------------------------- |
| `ObjectInputStream.readObject`, `readUnshared`              | Stream receiver, including constructor input   |
| `XMLDecoder.readObject`                                     | Decoder receiver                               |
| `Yaml.load`, `loadAll`, `loadAs`                            | Input argument 0                               |
| `XStream.fromXML`                                           | Input argument 0                               |
| `HessianInput.readObject`, `Hessian2Input.readObject`       | Input receiver                                 |
| `Kryo.readClassAndObject`, `readObject`, `readObjectOrNull` | Input argument 0                               |
| Fastjson `JSON.parseObject`, `JSON.parse`                   | Input argument 0, with unsafe parsing evidence |

## Recognized guard proofs

Guards must apply to the same allocation or parameter instance before the sink. Local aliases share guard state; reassignment creates a different instance. At branch joins, a safety property must hold on every continuing branch. A filter applied after a read, or a permission applied to another parser, cannot suppress a finding.

For native serialization, the checker accepts an `ObjectInputFilter.Config.createFilter` pattern ending in `!*` without an earlier universal allow. Literal local patterns and filter variables are supported. For example:

```java
ObjectInputStream stream = new ObjectInputStream(input);
stream.setObjectInputFilter(
    ObjectInputFilter.Config.createFilter("com.example.dto.*;!*"));
Object result = stream.readObject();
```

Wildcard-only filters, `*;!*`, unknown filter factories, and permissive replacement filters retain findings. A lambda can also prove safety when it rejects everything or explicitly rejects classes outside a literal class allowlist. Merely mentioning `Status.REJECTED` is insufficient.

A local `ObjectInputStream` subclass or anonymous override can prove safety through `resolveClass`: the descriptor name must be checked against a literal allowlist, a failed check must throw, and the allowed path must return `super.resolveClass` for that descriptor. Delegation alone, logging a failed check, and blacklist checks retain findings. Immutable literal field allowlists are scoped to their declaring class; visible writes invalidate the proof.

For SnakeYAML, construction with a proven `new SafeConstructor(...)` suppresses `load`, `loadAll`, and `loadAs`:

```java
Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions()));
Object result = yaml.load(text);
```

`new Yaml()` and `new Yaml(new Constructor(...))` retain findings. An unrelated class with the same qualified-name suffix does not establish safety.

For XStream, both a deny-all baseline and a restrictive, explicit class/package allowlist are required:

```java
XStream parser = new XStream();
parser.addPermission(NoTypePermission.NONE);
parser.allowTypes(new Class<?>[] { ExampleDto.class });
Object result = parser.fromXML(text);
```

`XStream.setupDefaultSecurity(parser)` can establish the baseline. `allowTypesByWildcard` accepts restrictive literal package patterns. Missing either step, universal patterns, `Object.class`, `AnyTypePermission.ANY`, unknown permission additions, and subsequent parser reassignment retain findings. Resetting the baseline also clears the earlier allowlist proof.

Fastjson sinks require positive evidence: `SupportAutoType`, a locally enabled `ParserConfig` passed to the call, a preceding global autoType enablement, or an unsafe `Object.class`/`Class.class`/dynamic class target. A concrete DTO parse without such evidence is outside this checker's sink policy. A possible autoType enablement on either branch remains reportable.

## Scope and validation

Guard proofs are local AST analysis, cached per function. They do not establish hardening across arbitrary helper calls, lifecycle methods, external subclass definitions, reflection, or unseen global Fastjson configuration. Unknown effects cannot establish safety; loops, exception flow, and unsupported control flow conservatively discard earlier guard proofs. Taint still depends on the engine's source and library propagation models. A suppressed finding is recognition of the configured guard pattern, not a security certification of the parser, its version, or the allowed DTO classes.

The regression suite parses real Java syntax, checks ordering/alias/branch behavior, and exercises tainted and untainted sink dispatch for every built-in API. A full CLI/SARIF test scans 21 methods and checks 16 unsafe findings, five suppressions, and source-to-sink traces. Its generated fixtures stay under `report/` and are removed after the test. Run the suite with:

```sh
node -r ./node_modules/tsx/dist/cjs/index.cjs -e "const Mocha = require('mocha'); const mocha = new Mocha({timeout: 30000}); mocha.addFile('test/java/test-java-deser-guard-checker.ts'); mocha.run(failures => { process.exitCode = failures ? 1 : 0; });"
node ./node_modules/typescript/bin/tsc --noEmit
node ./node_modules/typescript/bin/tsc -p tsconfig.change-impact.json
```
