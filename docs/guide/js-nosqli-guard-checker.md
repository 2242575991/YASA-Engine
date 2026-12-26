# Guard-aware MongoDB and Mongoose NoSQL injection checker

Enable `taint-flow-js-nosql-injection-guard` explicitly, or select checker
`taint_flow_js_nosql_injection_guard`. Existing JavaScript packs are unchanged.
The checker reports CWE-943 findings through YASA's normal taint output, including
source and sink traces, call stacks, and deduplication.

For example, from the repository root:

```sh
node -r ./node_modules/tsx/dist/cjs/index.cjs src/main.ts \
  --language javascript \
  --checkerPackIds taint-flow-js-nosql-injection-guard \
  --ruleConfigFile resource/example-rule-config/rule_config_js_nosqli_guard.json \
  --sourcePath /path/to/project
```

Use the CLI's `--help` for the complete analysis and output options.

## Sources, sinks, and configuration

The example rule file and built-in fallback have identical source and sink
definitions. Default sources cover `body`, `query`, `params`, `cookies`, and
`headers` on `req`, `request`, `ctx.request`, and `this.ctx.request`. Entry point
collection and custom source/entry point support come from the existing JavaScript
taint checker. A source value must carry `JS_INPUT` taint to produce a finding;
method names alone do not produce findings.

| Method                                                           | Inspected arguments (zero-based) |
| ---------------------------------------------------------------- | -------------------------------- |
| `find`, `findOne`, `findOneAndDelete`, `deleteOne`, `deleteMany` | `0`: filter                      |
| `countDocuments`                                                 | `0`: filter                      |
| `findOneAndUpdate`, `updateOne`, `updateMany`                    | `0`: filter; `1`: update         |
| `findOneAndReplace`                                              | `0`: filter; `1`: replacement    |
| `distinct`                                                       | `1`: filter                      |
| `aggregate`                                                      | `0`: pipeline                    |
| `$where`                                                         | `0`: JavaScript code             |

`$where` properties nested inside filters or pipelines also receive code-sensitive
analysis. The `distinct` field selector, projections, callbacks, and options are
outside the inspected query argument positions.

Absent `sources` or `sinks` sections receive built-in defaults. An explicitly
provided section replaces that default section; an empty `FuncCallTaintSink` array
disables sinks. Configured sink rules support `fsig` wildcard matching, numeric
string `args` indexes, and an optional `attribute`. Use
`NoSQLJavaScriptInjection` for a configured code-execution argument. Narrow
`*.findOne` to `User.findOne`, for example, when unrelated APIs use the same method
name. The fallback uses method signatures rather than database type resolution,
so a matching method on an unrelated receiver can require configuration.

## Suppression requires a local proof

These ordinary field queries exclude operator objects:

```ts
User.findOne({ email: String(req.body.email) })
User.findOne({ age: Number(req.body.age) })
User.findOne({ _id: new ObjectId(req.params.id) })
User.findOne({ email: { $eq: req.body.email } })

const email = req.body.email
if (typeof email !== 'string') return
User.findOne({ email })

if (typeof email === 'string' && /^[a-z0-9_]+$/.test(email)) {
  User.findOne({ email })
}
```

Positive branches, terminating rejection branches (`return` or `throw`), relevant
short-circuit branches, and strict literal `.includes(...)` allowlists can provide
proofs. Every potentially tainted field must be protected. The analysis follows
local primitive assignments and query construction, joins branches by intersection,
and invalidates facts on reassignment, object mutation, or unknown calls. It does
not change taint or sanitizer state in other checkers.

`mongoSanitize.sanitize(query)` is recognized both as a returned query and as an
in-place operation before the sink. This models the operator-key removal contract
of `express-mongo-sanitize`; sanitizing a string is not JavaScript escaping.
Canonical `ObjectId`, `mongodb.ObjectId`, `mongoose.Types.ObjectId`, and
`Types.ObjectId` constructors are recognized. CommonJS and ES module imports from
`mongodb`, `bson`, `mongoose`, and `express-mongo-sanitize` retain their known
identity; local shadowing or reassignment prevents suppression. Unbound canonical
names assume the standard implementation. Renamed imports are conservatively
reported. Converting an object can invoke application-defined coercion hooks, so
such a call also invalidates preceding proofs about other values.

## Patterns that still report

```ts
User.findOne(req.body)
User.findOne({ email: req.body.email })
User.findOne({ $where: String(req.body.code) })

if (Boolean(req.body.email)) {
  User.findOne({ email: req.body.email })
}

let email = req.body.email
if (typeof email !== 'string') console.log('invalid')
User.findOne({ email })
```

`$where` executes JavaScript, so primitive conversion, a string type guard,
concatenation, or a neighboring `$eq` wrapper does not make tainted code safe.
An `$eq` value is treated as data only at a field equality position. Other unsafe
fields or operators still produce findings. Boolean truthiness and regex tests
without a primitive type check admit object values; a TypeScript `as string`
assertion has no runtime effect. Late checks, checks of another binding,
nonterminating checks, and reassigned values do not provide proof.

Dynamic property names and spreads remain conservative. The JS parser lowers
arrays to numeric object properties and drops computed object-key flags; the
checker handles array entries and uses key/property locations to retain computed
key evidence. Try/catch, loops, unknown calls, cross-function guards, and aliases
without sufficient local proof can produce conservative findings. The checker
does not claim to validate arbitrary application sanitizers, aggregation scripting
operators beyond `$where`, authorization, or schema correctness.

## Validation

The regression suite uses the production JS/TS parser, real taint values and normal
finding hooks, and full single-file analyzer runs with request parameter sources.
It covers each sink, guard acceptance and rejection, source-to-sink traces,
deduplication, runtime field taint, rule parity, and opt-in registration anchors.

```sh
node ./node_modules/typescript/bin/tsc --noEmit
node ./node_modules/typescript/bin/tsc -p tsconfig.change-impact.json
node ./node_modules/prettier/bin/prettier.cjs --check \
  src/checker/taint/js/js-nosqli-guard-checker.ts \
  src/checker/taint/js/js-nosqli-guards.ts \
  test/javascript/test-js-nosqli-guard-checker.ts \
  resource/example-rule-config/rule_config_js_nosqli_guard.json \
  docs/guide/js-nosqli-guard-checker.md
node -r ./node_modules/tsx/dist/cjs/index.cjs -e "const Mocha = require('mocha'); const mocha = new Mocha({timeout: 30000}); mocha.addFile('test/javascript/test-js-nosqli-guard-checker.ts'); mocha.run(failures => { process.exitCode = failures ? 1 : 0; });"
```
