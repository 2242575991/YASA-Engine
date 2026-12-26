# JavaScript/TypeScript path traversal guards (CWE-22)

The opt-in `taint_flow_js_path_traversal_guard` checker reports untrusted paths
reaching Node.js file operations or Express file responses. Archive member names
are input paths too, so extraction code using file-write sinks is covered.
Findings retain YASA's source-to-sink traces and carry the `CWE-22` sink attribute.
The checker imposes no finding-count limit.

## Enable the checker

Select the `taint-flow-js-path-traversal-guard` pack explicitly:

```sh
node -r ./node_modules/tsx/dist/cjs/index.cjs src/main.ts \
  --sourcePath /path/to/project \
  --language javascript \
  --analyzer JavaScriptAnalyzer \
  --checkerPackIds taint-flow-js-path-traversal-guard \
  --ruleConfigFile resource/example-rule-config/rule_config_js_path_traversal_guard.json \
  --report report/path-traversal
```

`--language typescript` is also accepted by the CLI. Alternatively, select
`--checkerIds taint_flow_js_path_traversal_guard`. The example rule file and built-in
fallback contain the same sinks; the fallback works without a rule file. Custom
source, entrypoint, and additional sink rules use the existing rule schema.
Existing JavaScript packs do not enable this checker.

## Inputs and file operations

Built-in member-access sources recognize these conventional names:

- `req` / `request`: `query`, `params`, `body`, and `headers`.
- `ctx` / `this.ctx`: those fields directly or under `request`.
- Node.js `process.argv` and `process.env`.
- Archive `entry`, `zipEntry`, and `archiveEntry`: `path`, `name`, and `fileName`.

These names are local heuristics, not framework type resolution. Configure
sources for different receiver names or archive APIs. `ONLY_CUSTOM` disables
built-in source inference and retains configured sources and entrypoints.

Only the first argument is a path sink. File contents, encoding options, callbacks,
and the display filename of `res.download` are not path arguments.

| Receiver      | Methods                                                                                                                                           |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| `fs`          | `readFile`, `readFileSync`, `writeFile`, `writeFileSync`, `createReadStream`, `createWriteStream`, `unlink`, `unlinkSync`, `rm`, `rmSync`, `open` |
| `fs.promises` | `readFile`, `writeFile`, `unlink`, `rm`                                                                                                           |
| `res`         | `sendFile`, `download`                                                                                                                            |

CommonJS and ES imports, including `node:fs`, `node:fs/promises`, renamed imports,
and destructured methods, are resolved locally for sink recognition. Guards require
an actual `path` / `node:path` import or require binding; a same-named local helper
does not supply containment evidence.

## Suppressed patterns

The checker suppresses a particular sink only when source analysis proves its
path safe at that call. It does not remove taint or register global sanitizers.
Both terminating rejection checks and sinks inside a positively guarded branch
can supply the proof.

### Canonical root confinement

```js
const path = require('node:path')
const fs = require('node:fs')
const ROOT = '/srv/uploads'

function read(req) {
  const resolved = path.resolve(ROOT, req.query.file)
  if (!resolved.startsWith(ROOT + path.sep)) return
  fs.readFileSync(resolved)
}
```

The root must be a fixed, canonical absolute directory, a `__dirname`-derived
directory, or a statically resolved equivalent. The prefix must include the
separator boundary. A root string that already ends in a separator also qualifies.
The equality-inclusive rejection form is recognized:

```js
if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) return
```

For `const rel = path.relative(ROOT, resolved)`, the checker requires **both**
rejection of parent-prefixed relative paths and rejection of absolute relative
results. For example:

```js
if (rel.startsWith('..') || path.isAbsolute(rel)) throw new Error('outside root')
```

The same rules apply to archive member paths canonicalized inside extraction loops.

### Basenames, finite filenames, and file responses

- `path.join(ROOT, base)` qualifies when `base = path.basename(input)` and a
  dominating check rejects both `.` and `..`.
- A terminating filename regex check can qualify when the recognized anchored
  pattern excludes directory separators and dot segments, for example
  `/^[a-zA-Z0-9_-]+$/` or `/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/`.
- **`/^[a-zA-Z0-9._-]+$/` alone is insufficient:** it accepts `..`. Pair that
  pattern with explicit dot-segment rejection. Stateful `g`/`y` regexes do not
  establish a filename proof.
- `ALLOWED.includes(name)` / `ALLOWED.has(name)` qualifies when `ALLOWED` is a
  nonempty static array or Set of literal filenames and rejection terminates.
  Mutated or escaped collections, including mutation through aliases or closures,
  do not qualify.
- A switch that assigns only static filenames on every continuing case and rejects
  the default can establish a finite choice. A dynamic default cannot.
- `res.sendFile(path, { root: ROOT })` and `res.download` with a fixed `root` option
  qualify. Download options may follow its optional display filename. A spread or
  dynamic root cannot establish a proof.

## Reported patterns and scope

The checker continues reporting tainted paths after a bare `startsWith(ROOT)` when
the root lacks a trailing separator: a sibling directory can share that prefix.
Neither `path.normalize`, unguarded `path.join`, nor a single string replacement
establishes containment. Logging a rejection, checking after the file operation,
checking another value, or reassigning the checked value does not protect the sink.

Proofs follow lexical bindings, value aliases, branch termination, and expression
evaluation order. Loop bodies can establish fresh local proofs. Unknown calls and
unsupported control flow lose proofs conservatively. In particular, exception
edges and dynamic scopes do not inherit containment evidence. This can produce
false positives for safe helper functions or more elaborate validation patterns.
Mutated path APIs or response options do not establish fixed-root evidence.
Platform-specific path variants are conservatively reported rather than sharing
basename proofs across incompatible separator conventions.

Source locations are matched by line **and column**, with the UAST parser's
one-based columns translated to TypeScript offsets. Original in-memory analyzer
source is preferred over disk. Missing source, syntax errors, or an unmatched call
location never establish a guard. Parsed source and decisions are cached per
checker and reset for each analysis; changed source invalidates its cached proofs.

Containment is lexical. The checker does not prove filesystem symlink behavior,
race freedom, archive-library internals, or the semantics of custom validators.
Configured external sinks retain their existing rule behavior.

## Validation

```sh
node ./node_modules/typescript/bin/tsc --noEmit
node ./node_modules/typescript/bin/tsc -p tsconfig.change-impact.json
node ./node_modules/prettier/bin/prettier.cjs --check \
  src/checker/taint/js/js-path-traversal-guard-checker.ts \
  src/checker/taint/js/js-path-traversal-guards.ts \
  test/javascript/test-js-path-traversal-guard-checker.ts \
  resource/example-rule-config/rule_config_js_path_traversal_guard.json \
  docs/guide/js-path-traversal-guard-checker.md
node -r ./node_modules/tsx/dist/cjs/index.cjs -e "const Mocha = require('mocha'); const mocha = new Mocha({ timeout: 60000 }); mocha.addFile('test/javascript/test-js-path-traversal-guard-checker.ts'); mocha.run(failures => { process.exitCode = failures ? 1 : 0; });"
```

The suite exercises proofs, unsafe checks, every built-in sink, source policies,
aliases, cache invalidation, uncapped findings, registration anchors, and the real
JavaScript/TypeScript parser-to-finding pipeline. File operations in test fixtures
are analyzed as source; the fixtures are not executed.
