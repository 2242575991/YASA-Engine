# Java path traversal guard checker

Select the opt-in CWE-22 checker directly. No checker pack changes are required:

```sh
node --require tsx/cjs src/main.ts /path/to/java/project \
  --analyzer JavaAnalyzer \
  --checkerIds taint_flow_java_path_traversal_guard \
  --report logs/path-traversal-report
```

`SpringAnalyzer` is also supported. Built-in rules cover `Files.readAllBytes`,
`readString`, `readAllLines`, `newInputStream`, `newOutputStream`, `write`,
`writeString`, `copy`, `move`, `delete`, and `deleteIfExists`; the constructors of
`FileInputStream`, `FileOutputStream`, `FileReader`, `FileWriter`,
`RandomAccessFile`, `FileSystemResource`, and `UrlResource` are also sinks. Both
path operands of copy and move are checked independently. The checker reuses Java
main and Spring HTTP entrypoint/source collection and includes servlet parameter
and header sources for both `javax` and `jakarta` packages.

For explicit rules, add:

```sh
--ruleConfigFile resource/example-rule-config/rule_config_java_path_traversal_guard.json
```

The same bundled rules are the fallback when no rule file is supplied. Custom
source and sink categories override the corresponding defaults; an explicit empty
sink array disables that category. Constructor rules use simple class-name fsigs.
The checker preserves matching method closures by AST identity during pruning,
including overloaded methods. Local import resolution covers qualified, explicit,
and wildcard-imported file I/O types without modifying shared symbols.

Suppression requires a local proof at the actual sink argument. Supported proofs
include normalized absolute `Path.startsWith(Path)` against a trusted constant or
final root, real-path containment, and canonical `File` strings compared against a
canonical root **plus `File.separator`**. For example:

```java
Path base = Paths.get("/srv/data");
Path target = base.resolve(userPath).toAbsolutePath().normalize();
if (!target.startsWith(base.toAbsolutePath().normalize())) {
    throw new SecurityException();
}
Files.readString(target);
```

Basenames from `FilenameUtils.getName` or `Path.getFileName` need a strict filename
whitelist. Dot-permitting regexes also need explicit rejection of `..`;
`^[a-zA-Z0-9._-]+$` alone is insufficient. Exact immutable `Set.of` membership,
safe `Map.of` selections, rejecting-default switches, known enum names, UUIDs,
and parsed integers can establish bounded filenames. Arbitrary regexes and
unresolved custom validation calls do not establish proofs.

The checker retains findings for plain canonical string prefix checks, weak
blacklists, nonterminating or late checks, optional checks, reassigned values,
different checked operands, caught validation failures, and untrusted roots.
Proofs track aliases, lexical scopes, branch joins, and successful continuations;
they never remove taint from shared values. Unsupported control flow and
interprocedural validation are handled conservatively and can produce findings
requiring manual review.

Normalized lexical containment addresses path syntax. It does not establish that
symbolic links cannot escape a directory or that a check and open are atomic.
Real-path checks also have a check/open race. Use appropriate filesystem access
controls and race-resistant open operations when these threats apply.

Run the tests with programmatic Mocha on Node 26:

```sh
node -e "require('tsx/cjs'); const m = new (require('mocha'))({timeout:180000}); m.addFile('test/java/test-java-path-traversal-guard-checker.ts'); m.run(f => process.exit(f ? 1 : 0));"
node node_modules/typescript/bin/tsc --noEmit
node node_modules/typescript/bin/tsc -p tsconfig.change-impact.json
```

Tests parse real Java ASTs and run both analyzers as separate CLI processes in
fallback and configured modes, checking exact finding/codeFlow parity and SARIF
2.1.0 locations. Fixtures and reports stay under ignored
`logs/pr39-validation-artifacts`. Java fixtures are analyzed, never executed.
Enums are tested only through parsed ASTs because the upstream Java callgraph
collector does not terminate on enum fixture declarations.
