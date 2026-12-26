# Java server-side template injection checker

`taint_flow_java_ssti` reports Java input that reaches a template source, reader,
expression, or template name. Findings use `JAVA_INPUT` source traces and the
`JavaSSTI:CWE-1336` sink attribute. The checker adds no finding-count limit.

## Enable the checker

Select the opt-in pack `taint-flow-java-ssti`, or select the checker ID directly.
The default and inner Java packs retain their existing checker lists.

```sh
node -r ./node_modules/tsx/dist/cjs/index.cjs src/main.ts --language java --sourcePath /path/to/java-project --checkerPackIds taint-flow-java-ssti
```

The pack contains this checker, `callgraph`, and `sanitizer`. It reuses Java main,
Spring, and custom entrypoint collection from the existing Java checker. Entry
point mode `ONLY_CUSTOM` continues to require configured entrypoints.

The built-in rules work without an external rule file. The equivalent example is
`resource/example-rule-config/rule_config_java_ssti.json`; pass it through
`--ruleConfigFile` to extend or review the configuration. Servlet sources include
`getParameter`, `getParameterValues`, `getHeader`, `getQueryString`, and `getReader`
on both `javax.servlet.http.HttpServletRequest` and its Jakarta counterpart.
Existing Java taint propagation and collected Spring parameter sources also apply.

Custom rules retain their argument selectors, sanitizer IDs, and preconditions.
A configured rule with the same receiver, method, and arguments overrides the
built-in rule's corresponding options. Additional wrapper sinks are additive.
Custom sinks receive no name or resolver suppression unless they explicitly opt
into a supported `sstiKind` policy.

## Template input selection

Argument positions below are zero based.

| Engine     | Sink                                                                                           | Selected input                                  |
| ---------- | ---------------------------------------------------------------------------------------------- | ----------------------------------------------- |
| FreeMarker | `new Template(name, sourceOrReader, cfg)`                                                      | Argument 1                                      |
| FreeMarker | `StringTemplateLoader.putTemplate(name, source)`                                               | Argument 1                                      |
| FreeMarker | `Template.process(model, writer)`                                                              | Previously recorded template source             |
| Velocity   | `Velocity.evaluate` / `VelocityEngine.evaluate`                                                | Argument 3, source string or reader             |
| Velocity   | `Velocity.mergeTemplate` / `VelocityEngine.mergeTemplate`                                      | Argument 0, template name                       |
| Thymeleaf  | `TemplateEngine.process`, Spring 5/6 `SpringTemplateEngine.process`, `ITemplateEngine.process` | Argument 0, template expression/name            |
| Pebble     | `PebbleEngine.getLiteralTemplate`                                                              | Argument 0, source; current and legacy packages |
| Jinjava    | `Jinjava.render`                                                                               | Argument 0, source                              |
| Mustache   | `MustacheFactory.compile` / `DefaultMustacheFactory.compile`                                   | Argument 0, reader/source                       |

Matching uses Java receiver/type evidence and the engine's native sink matcher.
An unrelated application's `process` or `render` method is not a built-in sink.

FreeMarker provenance follows `StringReader` into the template constructor and
follows loader entries through `Configuration.setTemplateLoader`, `getTemplate`,
and `Template.process`. Metadata stays with engine value clones and aliases.
Processing is checked against that original source value, rather than against the
model argument or generic receiver taint. A model containing request values with
a constant template therefore does not produce an SSTI finding. A constructor or
loader insertion and its subsequent rendering can each produce a finding.

## Recognized guards

Name validation is evaluated structurally in the enclosing Java method. A
rejecting branch must return or throw on every path before execution reaches the
sink. Positive validation also applies to a sink inside the validated branch.

```java
if (!Set.of("home", "about").contains(tpl)) {
    throw new IllegalArgumentException();
}
engine.process(tpl, context);
```

The checker recognizes constant `Set.of` / `List.of` collections and named local
or class allowlists initialized from string literals. A class allowlist must have
no assignment to its reference anywhere in that class. Unknown or mutable
collections cannot establish a proof. Shadowed collection factories, regex
classes, and allowlist parameters are rejected.

Strict template-key checks use
`tpl.matches("^[a-zA-Z0-9_-]+$")` or
`Pattern.matches("^[a-zA-Z0-9_-]+$", tpl)`. Equivalent `A-Za-z` ordering and an
escaped final hyphen are recognized. Broader character classes, dynamic patterns,
and missing rejection paths do not suppress findings.

A traditional `switch` can map every reaching case to a string literal with a
`break`, provided its default rejects the input or also assigns a literal. A
missing default, unchecked fallthrough, or a tainted assignment prevents this
proof. Literal template arguments are independently considered server-controlled.

These name policies apply to Thymeleaf `process` and Velocity `mergeTemplate`.
They do not suppress inline `evaluate`, `render`, `getLiteralTemplate`, reader
compilation, or FreeMarker source construction.

For FreeMarker, a local `Configuration` or typed configuration parameter must
explicitly receive one of these settings before the relevant sink:

```java
cfg.setNewBuiltinClassResolver(TemplateClassResolver.SAFER_RESOLVER);
// Alternatively: TemplateClassResolver.ALLOWS_NOTHING_RESOLVER
```

Configuration aliases share the same resolver fact. Rebinding the variable to a
new configuration after template construction does not sandbox the earlier
template. A default configuration,
`UNRESTRICTED_RESOLVER`, a later setting, a setting on another object, an optional
setting, or an unknown configuration escape does not establish suppression.
Loader insertion is suppressed only after the exact loader is linked to a
configuration with the accepted setting; all locally known configurations using
that loader must satisfy the policy. Unknown loader escapes prevent suppression.
Processing uses configuration proofs only within the source's recorded scope.

The resolver policy is deliberately limited to class-construction restrictions.
It is not a proof that arbitrary template evaluation is safe. In particular,
FreeMarker documents `SAFER_RESOLVER` as a restricted version of class resolution,
and these settings do not disable the template language or independently protect
every exposed model object. See the [FreeMarker resolver API](https://freemarker.apache.org/docs/api/freemarker/core/TemplateClassResolver.html)
and [template security guidance](https://freemarker.apache.org/docs/app_faq.html).
Prefer server-controlled templates with request values bound as model data.

## Conservative boundaries

Checks after rendering, checks on another variable, logging-only checks, and
`tpl.replace("${", "")` do not suppress a finding. Reassignment or a possible
write after validation invalidates that validation. Unknown control flow does
not introduce new proofs; loop effects, caught exceptions, and possible writes
are treated conservatively. Guard decisions are recomputed at each event rather
than cached by AST node hash.

Name proofs concern local variables and parameters. Configuration and loader
proofs are intraprocedural, including direct aliases. The checker does not prove
arbitrary helper methods, reflective mutations, external writes to class fields,
cross-method sandbox initialization, modern switch expressions, or every custom
template loader. Unproven configurations remain reportable. Taint reachability
and receiver resolution retain the underlying Java analyzer's limitations.

The checker exposes its rules to the active analyzer's pruning inventory,
including when other packs are enabled, and restores the inventory methods at
analysis completion. It does not change the global rule registry or core files.

## Validation

```sh
node ./node_modules/typescript/bin/tsc --noEmit
node ./node_modules/typescript/bin/tsc -p tsconfig.change-impact.json
node ./node_modules/prettier/bin/prettier.cjs --check src/checker/taint/java/java-ssti-checker.ts src/checker/taint/java/java-ssti-guards.ts resource/example-rule-config/rule_config_java_ssti.json docs/guide/java-ssti-checker.md test/java/test-java-ssti-checker.ts
node -r ./node_modules/tsx/dist/cjs/index.cjs -e "const Mocha = require('mocha'); const mocha = new Mocha({ timeout: 30000 }); mocha.addFile('test/java/test-java-ssti-checker.ts'); mocha.run(failures => { process.exitCode = failures ? 1 : 0; });"
```

The suite covers parsed Java guard proofs, ineffective checks, every built-in sink,
model-only input, native finding traces, reader and loader provenance, opt-in
registration, fallback rules, legacy hook arguments, and analyzer isolation. Its
real Java analyzer integration includes twelve distinct findings in one method
to check that the checker imposes no ten-finding cap. Tests analyze source and do
not execute template engines or injection payloads.
