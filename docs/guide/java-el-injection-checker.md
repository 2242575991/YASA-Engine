# Java expression language injection (CWE-917)

Enable `taint_flow_java_el_injection` explicitly, or select the
`taint-flow-java-el-injection` pack. Existing default Java packs are unchanged.
The checker reuses Java main/Spring entrypoint discovery and the existing
`JAVA_INPUT` source and finding pipeline. It also supplies request parameter,
header and query-string return sources for Jakarta and Javax servlet requests.

```sh
node -r ./node_modules/tsx/dist/cjs/index.cjs src/main.ts ./application \
  --analyzer JavaAnalyzer \
  --checkerPackIds taint-flow-java-el-injection \
  --report ./report/java-el
```

For a Spring application use `--analyzer SpringAnalyzer`. Custom entrypoints and
sources can be supplied through `--ruleConfigFile`. Include
`"taint_flow_java_el_injection"` in each applicable rule's `checkerIds`.
`resource/example-rule-config/rule_config_java_el_injection.json` describes the
same sink coverage as the built-in fallback; selecting the pack requires no
external sink file. `elFamily` and `elPhase` document the checker-local handling
of these APIs. Library identity comes from resolved receiver types, callgraph
invocations, fully qualified names, or imported types in the Java AST.

| Family             | Expression input                                                        | Evaluation boundary                                                                  |
| ------------------ | ----------------------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| Spring SpEL        | `ExpressionParser` / `SpelExpressionParser.parseExpression`, argument 0 | `Expression` / `SpelExpression.getValue` and `setValue`, expression receiver         |
| OGNL               | `Ognl.getValue`, `setValue`, `parseExpression`, argument 0              | These APIs are configured boundaries; parsed origins also follow the returned object |
| MVEL               | `MVEL.eval`, `evalToBoolean`, `evalToString`, argument 0                | Direct call                                                                          |
| MVEL compiled      | `MVEL.compileExpression`, argument 0                                    | `MVEL.executeExpression`, argument 0                                                 |
| Commons JEXL 3     | `JexlEngine.createExpression` / `createScript`, argument 0              | `JexlExpression.evaluate` / `JexlScript.execute`, expression receiver                |
| Jakarta / Javax EL | Three-argument `ExpressionFactory.createValueExpression`, argument 1    | `ValueExpression.getValue`, expression receiver                                      |
| Jakarta / Javax EL | `ELProcessor.eval`, argument 0                                          | Direct call                                                                          |

Parsed/compiled expression origins retain the original input value and its
validation proof on the analyzer's symbolic return value. This preserves source
traces across stored expressions and avoids treating evaluation context, root
object, or `setValue` data arguments as expression source text. Parsing alone
does not emit a SpEL, JEXL, compiled MVEL, or ValueExpression finding. There is no
checker-specific limit on the number of findings.

## Recognized restrictions

For SpEL, the actual first argument to `getValue` or `setValue` must be proven to
come from `SimpleEvaluationContext.forReadOnlyDataBinding().build()`,
`forReadWriteDataBinding().build()`, or a `SimpleEvaluationContext` constructor.
Local aliases are supported. A default evaluation with no context, a standard
context, an unknown context, or reassignment to a standard context still reports.
An unused safe context elsewhere in the method provides no suppression.

For JEXL, the engine that creates the expression must be proven to originate
from `new JexlBuilder().sandbox(new JexlSandbox(false)).create()`. The Java
parser's Boolean literal representation is checked explicitly. Engine aliases
retain the proof; permissive, unknown, unrelated, or reassigned engines do not.
Unrecognized builder customization and externally supplied sandbox objects are
conservatively unproven.

Identifier validation must dominate the expression-input boundary, either inside
a successful branch or after a rejecting branch that unconditionally returns
or throws. Examples:

```java
if (!Pattern.matches("^[a-zA-Z0-9_.]+$", expr)) {
    throw new IllegalArgumentException();
}
MVEL.eval(expr);
```

```java
if (!Set.of("name", "age").contains(expr)) return;
parser.parseExpression(expr).getValue();
```

`String.matches("^[a-zA-Z0-9_]+$")` is also supported. The accepted regex grammar
is deliberately small: an anchored, nonempty character class containing only
ASCII letter/digit ranges, underscore and optional dot, followed by `+` and `$`.
Fixed `Set.of` allowlists contain only string literals, including when assigned
to a local variable. A wrong input variable, ignored result, broad regex,
nonterminating rejection, subsequent input assignment, or validation after
parsing/evaluation cannot establish this proof. Binding untrusted data to a
variable does not validate that data for use as expression text.

## Scope and verification

Guard proofs use structured, method-local AST control flow and conservative
branch merges. They do not infer restrictions from comments, variable names,
custom validation helpers, dynamic allowlists, unknown builder operations, or
cross-method context factories. Loop writes invalidate affected facts, and a
caught rejection does not establish a guard outside the `try` statement. These
limits can produce findings that need manual review; suppression is not a
general guarantee that arbitrary application expressions are safe.

Run the TypeScript checks and the complete checker test suite:

```sh
node ./node_modules/typescript/bin/tsc --noEmit
node ./node_modules/typescript/bin/tsc -p tsconfig.change-impact.json
node -r ./node_modules/tsx/dist/cjs/index.cjs -e "const Mocha = require('mocha'); const mocha = new Mocha({ timeout: 30000 }); mocha.addFile('test/java/test-java-el-injection-checker.ts'); mocha.run(failures => { process.exitCode = failures ? 1 : 0; });"
```

Tests exercise parser-produced Java ASTs through the actual checker hooks and
finding builder, and include a full Java scanner/SARIF integration with both
positive and suppressed locations. The example rule file and registration
anchors are checked against the built-in coverage.
