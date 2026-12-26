import { afterEach, beforeEach, describe, it } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import type { CallExpression, Node } from '../../src/types/uast'
import { children, isNoSqlArgumentSafe, reference } from '../../src/checker/taint/js/js-nosqli-guards'

const Config = require('../../src/config')
const Rules = require('../../src/checker/common/rules-basic-handler')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const { PrimitiveValue } = require('../../src/engine/analyzer/common/value/primitive')
const { ObjectValue } = require('../../src/engine/analyzer/common/value/object')
const { markTaintSource } = require('../../src/checker/taint/common-kit/source-util')
const { parseSingleFile } = require('../../src/engine/parser/javascript/js-ast-builder')
const Checker = require('../../src/checker/taint/js/js-nosqli-guard-checker')
const SOURCE_FILE = '/test/js-nosqli/route.ts'
const ROOT = path.resolve(__dirname, '../..')

function parse(code: string, wrap = true): { ast: Node; sink: CallExpression } {
  const ast = parseSingleFile(wrap ? `function route(req, input, other) {\n${code}\n}` : code, {
    sourcefile: SOURCE_FILE,
  }) as Node
  const calls: CallExpression[] = []
  function attach(node: Node, parent?: Node): void {
    node.parent = parent
    if (
      node.type === 'CallExpression' &&
      /\.(find|findOne|findOneAndUpdate|findOneAndDelete|findOneAndReplace|updateOne|updateMany|deleteOne|deleteMany|countDocuments|distinct|aggregate|\$where)$/.test(
        reference(node.callee) ?? ''
      )
    ) {
      calls.push(node)
    }
    for (const child of children(node)) attach(child, node)
  }
  attach(ast)
  assert.ok(calls.length > 0, 'fixture must contain a NoSQL sink')
  return { ast, sink: calls[calls.length - 1] }
}

function safe(code: string, index = 0, codeMode = false, wrap = true): boolean {
  const { sink } = parse(code, wrap)
  return isNoSqlArgumentSafe(sink.arguments[index], sink, codeMode)
}

describe('JS NoSQL guard proofs on the production JS/TS UAST parser', () => {
  const cases: Array<[string, string, boolean]> = [
    ['raw request body', 'User.findOne(req.body)', false],
    ['raw field object', 'User.findOne({email: req.body.email, password: req.body.password})', false],
    ['String coercion', 'User.findOne({email: String(input)})', true],
    ['Number coercion', 'User.findOne({age: Number(input)})', true],
    ['ObjectId constructor', 'User.findOne({_id: new ObjectId(input)})', true],
    ['qualified ObjectId constructor', 'User.findOne({_id: new mongodb.ObjectId(input)})', true],
    ['Mongoose ObjectId constructor', 'User.findOne({_id: new mongoose.Types.ObjectId(input)})', true],
    ['Types ObjectId constructor', 'User.findOne({_id: new Types.ObjectId(input)})', true],
    ['boxed String is not primitive', 'User.findOne({email: new String(input)})', false],
    ['numeric unary coercion', 'User.findOne({age: +input})', true],
    ['string concatenation', 'User.findOne({email: "prefix" + input})', true],
    ['template coercion', 'User.findOne({email: `${input}`})', true],
    ['type assertion is erased, not coercion', 'User.findOne({email: input as string})', false],
    ['positive string branch', 'if (typeof input === "string") User.findOne({email: input})', true],
    ['reverse operands in type test', 'if ("string" === typeof input) User.findOne({email: input})', true],
    ['early return', 'if (typeof input !== "string") return; User.findOne({email: input})', true],
    ['early throw', 'if (typeof input !== "string") throw new Error(); User.findOne({email: input})', true],
    ['block early return', 'if (typeof input !== "string") { return; } User.findOne({email: input})', true],
    ['safe else branch', 'if (typeof input !== "string") log(); else User.findOne({email: input})', true],
    ['numeric type branch', 'if (typeof input === "number") User.findOne({age: input})', true],
    ['boolean type branch', 'if (typeof input === "boolean") User.findOne({active: input})', true],
    ['negated type branch', 'if (!(typeof input !== "string")) User.findOne({email: input})', true],
    [
      'string and anchored regex',
      'if (typeof input === "string" && /^[a-z0-9_]+$/.test(input)) User.findOne({email: input})',
      true,
    ],
    [
      'fail-fast string or regex',
      'if (typeof input !== "string" || !/^[a-z0-9_]+$/.test(input)) return; User.findOne({email: input})',
      true,
    ],
    ['strict literal allowlist', 'if (["staff", "guest"].includes(input)) User.findOne({role: input})', true],
    ['loose value equality is not an allowlist', 'if (input == "staff") User.findOne({role: input})', false],
    ['literal equality wrapper', 'User.findOne({email: {$eq: input}})', true],
    ['operator-shaped data inside eq remains data', 'User.findOne({email: {$eq: {$where: input}}})', true],
    ['eq does not protect other operators', 'User.findOne({email: {$eq: input, $ne: other}})', false],
    ['eq does not protect sibling fields', 'User.findOne({email: {$eq: input}, role: other})', false],
    ['eq does not protect sibling where', 'User.findOne({email: {$eq: input}, $where: String(input)})', false],
    ['top-level eq is not field equality', 'User.findOne({$eq: input})', false],
    ['inline sanitizer', 'User.findOne(mongoSanitize.sanitize(req.body))', true],
    ['in-place sanitizer', 'let q = req.body; mongoSanitize.sanitize(q); User.findOne(q)', true],
    ['in-place request sanitizer', 'mongoSanitize.sanitize(req.body); User.findOne(req.body)', true],
    ['saved primitive coercion', 'let email = String(input); User.findOne({email})', true],
    ['saved safe query', 'const q = {email: String(input)}; User.findOne(q)', true],
    [
      'copied primitive proof',
      'let email = String(input); let copy = email; input = other; User.findOne({email: copy})',
      true,
    ],
    ['literal query', 'User.findOne({role: "guest", age: 18})', true],
    ['constant where code', 'User.findOne({email: String(input), $where: "return true"})', true],
    ['where coercion is still code', 'User.findOne({$where: String(input)})', false],
    ['where concatenation is still code', 'User.findOne({$where: "this.name == " + String(input)})', false],
    ['where numeric coercion is still code', 'User.findOne({$where: Number(input)})', false],
    ['where type guard is still code', 'if (typeof input !== "string") return; User.findOne({$where: input})', false],
    [
      'sanitizing a string inside where is not code escaping',
      'User.findOne({$where: mongoSanitize.sanitize(input)})',
      false,
    ],
    ['Boolean truthiness check', 'if (Boolean(input)) User.findOne({email: input})', false],
    ['bare truthiness check', 'if (input) User.findOne({email: input})', false],
    ['regex implicitly coerces objects', 'if (/^[a-z0-9_]+$/.test(input)) User.findOne({email: input})', false],
    ['nonterminating guard', 'if (typeof input !== "string") log(); User.findOne({email: input})', false],
    ['late guard', 'User.findOne({email: input}); if (typeof input !== "string") return', false],
    ['late sanitizer', 'User.findOne(req.body); mongoSanitize.sanitize(req.body)', false],
    [
      'reassigned guarded variable',
      'if (typeof input !== "string") return; input = other; User.findOne({email: input})',
      false,
    ],
    ['reassigned coerced variable', 'let email = String(input); email = other; User.findOne({email})', false],
    ['reassigned sanitized query', 'let q = req.body; mongoSanitize.sanitize(q); q = other; User.findOne(q)', false],
    ['mutated sanitized query', 'let q = req.body; mongoSanitize.sanitize(q); q.email = other; User.findOne(q)', false],
    [
      'mutated query through an alias',
      'const q = {email: String(input)}; const alias = q; alias.email = other; User.findOne(q)',
      false,
    ],
    ['guard for another variable', 'if (typeof other !== "string") return; User.findOne({email: input})', false],
    [
      'object type guard permits operator objects',
      'if (typeof input === "object") User.findOne({email: input})',
      false,
    ],
    [
      'or branch permits unguarded values',
      'if (typeof input === "string" || other) User.findOne({email: input})',
      false,
    ],
    [
      'guard on one predecessor only',
      'if (other) { if (typeof input !== "string") return; } User.findOne({email: input})',
      false,
    ],
    [
      'partial termination is insufficient',
      'if (typeof input !== "string") { if (other) return; } User.findOne({email: input})',
      false,
    ],
    [
      'caught throw is insufficient',
      'try { if (typeof input !== "string") throw new Error(); } catch(e) {} User.findOne({email: input})',
      false,
    ],
    [
      'loop guard is not guaranteed',
      'while (other) { if (typeof input !== "string") return; } User.findOne({email: input})',
      false,
    ],
    [
      'callback guard is not a caller guard',
      'const check = () => { if (typeof input !== "string") return; }; User.findOne({email: input})',
      false,
    ],
    [
      'unknown call may invalidate captured variable',
      'if (typeof input !== "string") return; mutate(); User.findOne({email: input})',
      false,
    ],
    [
      'object coercion can invoke a mutating hook',
      'if (typeof input !== "string") return; Number({valueOf() { input = other; return 1; }}); User.findOne({email: input})',
      false,
    ],
    [
      'object coercion inside the query can invalidate a guard',
      'if (typeof input !== "string") return; User.findOne({age: Number(other), email: input})',
      false,
    ],
    [
      'predicate reassignment invalidates proof',
      'if (typeof input === "string" && (input = other)) User.findOne({email: input})',
      false,
    ],
    [
      'unknown predicate call can invalidate the checked variable',
      'if (typeof input === "string" && mutate()) User.findOne({email: input})',
      false,
    ],
    [
      'unknown argument call can invalidate another field',
      'if (typeof input !== "string") return; User.findOne({a: {$eq: mutate()}, email: input})',
      false,
    ],
    ['different inner binding', '{ let input = String(other); } User.findOne({email: input})', false],
    ['shadowed String binding', 'function String(x) { return x; } User.findOne({email: String(input)})', false],
    ['shadowed ObjectId binding', 'const ObjectId = other; User.findOne({_id: new ObjectId(input)})', false],
    ['unrelated sanitize method', 'User.findOne(other.sanitize(req.body))', false],
    [
      'shadowed mongoSanitize binding',
      'const mongoSanitize = other; User.findOne(mongoSanitize.sanitize(req.body))',
      false,
    ],
    ['dynamic key can select where', 'User.findOne({[input]: String(other)})', false],
    ['static computed field', 'User.findOne({["email"]: String(input)})', true],
    ['spread retains operator risk', 'User.findOne({...req.body, email: String(input)})', false],
    ['nested aggregation match', 'User.aggregate([{$match: {email: input}}])', false],
    ['guarded aggregation match', 'User.aggregate([{$match: {email: String(input)}}])', true],
    [
      'both branches coerce',
      'let x; if (other) x = String(input); else x = Number(input); User.findOne({email: x})',
      true,
    ],
    ['only one branch coerces', 'let x; if (other) x = String(input); else x = input; User.findOne({email: x})', false],
    [
      'guarded conditional expression',
      'User.findOne({email: typeof input === "string" ? input : String(input)})',
      true,
    ],
    ['raw conditional arm', 'User.findOne({email: other ? String(input) : input})', false],
    [
      'member type check',
      'if (typeof req.body.email !== "string") return; User.findOne({email: req.body.email})',
      true,
    ],
    [
      'member write invalidates type check',
      'if (typeof req.body.email !== "string") return; req.body.email = other; User.findOne({email: req.body.email})',
      false,
    ],
    [
      'eq hides no side-effect write',
      'if (typeof input !== "string") return; User.findOne({a: {$eq: (input = other)}, email: input})',
      false,
    ],
  ]
  for (const [name, code, expected] of cases) {
    it(name, () => assert.strictEqual(safe(code), expected, code))
  }

  it('short-circuit string guard dominates a sink on the right', () => {
    assert.strictEqual(safe('typeof input === "string" && User.findOne({email: input})'), true)
  })
  it('short-circuit rejection dominates a sink on the right', () => {
    assert.strictEqual(safe('typeof input !== "string" || User.findOne({email: input})'), true)
  })
  it('direct $where strings retain taint after coercion', () => {
    assert.strictEqual(safe('User.$where(String(input))', 0, true), false)
  })
  it('distinct inspects its second argument', () => {
    assert.strictEqual(safe('User.distinct("email", {email: input})', 1), false)
  })
  it('shadowed String function parameter is not trusted', () => {
    assert.strictEqual(
      safe('function route(String, input) { User.findOne({email: String(input)}) }', 0, false, false),
      false
    )
  })
  it('does not import guard facts from a different function', () => {
    assert.strictEqual(
      safe(
        'function a(input) { if (typeof input !== "string") return; } function b(input) { User.findOne({email: input}) }',
        0,
        false,
        false
      ),
      false
    )
  })
  for (const [name, code, expected] of [
    ['ES module ObjectId import', 'import {ObjectId} from "mongodb"; User.findOne({_id: new ObjectId(input)})', true],
    [
      'CommonJS ObjectId import',
      'const {ObjectId} = require("mongodb"); User.findOne({_id: new ObjectId(input)})',
      true,
    ],
    [
      'ES module sanitize import',
      'import mongoSanitize from "express-mongo-sanitize"; User.findOne(mongoSanitize.sanitize(input))',
      true,
    ],
    [
      'CommonJS sanitize import',
      'const mongoSanitize = require("express-mongo-sanitize"); User.findOne(mongoSanitize.sanitize(input))',
      true,
    ],
    [
      'ObjectId from an unrelated module',
      'import {ObjectId} from "other"; User.findOne({_id: new ObjectId(input)})',
      false,
    ],
    [
      'sanitize from an unrelated module',
      'import mongoSanitize from "other"; User.findOne(mongoSanitize.sanitize(input))',
      false,
    ],
    [
      'reassigned imported sanitizer',
      'import mongoSanitize from "express-mongo-sanitize"; mongoSanitize = other; User.findOne(mongoSanitize.sanitize(input))',
      false,
    ],
  ] as Array<[string, string, boolean]>) {
    it(name, () => assert.strictEqual(safe(code, 0, false, false), expected))
  }
})

describe('JS NoSQL checker source, sink, and normal finding integration', () => {
  let previous: Record<string, unknown>
  let ready: boolean
  beforeEach(() => {
    previous = Object.fromEntries(
      [
        'analyzer',
        'language',
        'entryPointMode',
        'ruleConfigFile',
        'checkerIds',
        'checkerPackIds',
        'checkers',
        'printers',
      ].map((key) => [key, Config[key]])
    )
    ready = Rules.getPreprocessReady()
    Config.analyzer = 'JavaScriptAnalyzer'
    Config.language = 'javascript'
    Config.entryPointMode = 'BOTH'
    Config.ruleConfigFile = ''
    Rules.setPreprocessReady(true)
  })
  afterEach(() => {
    Object.assign(Config, previous)
    Rules.setPreprocessReady(ready)
  })

  function run(code: string, taintedIndexes = [0], configure?: (checker: any) => void) {
    const { ast, sink } = parse(code)
    const manager = new ResultManager()
    const checker = new Checker(manager)
    configure?.(checker)
    const source = children(children(ast)[0])[1] ?? sink
    const values = sink.arguments.map((argument, index) => {
      const value = new PrimitiveValue('', 'input', 'input', 'string')
      if (taintedIndexes.includes(index)) markTaintSource(value, { path: source, kind: 'JS_INPUT' })
      return { index, node: argument, value, kind: 'positional' }
    })
    const info = { fclos: { vtype: 'fclos', qid: reference(sink.callee) }, callInfo: { callArgs: { args: values } } }
    const state = { callstack: [{ vtype: 'fclos', ast: { node: ast } }] }
    checker.triggerAtFunctionCallBefore(null, null, sink, state, info)
    return { checker, manager, sink, info, state, findings: manager.getFindings().taintflow ?? [] }
  }

  for (const method of [
    'find',
    'findOne',
    'findOneAndUpdate',
    'findOneAndDelete',
    'findOneAndReplace',
    'updateOne',
    'updateMany',
    'deleteOne',
    'deleteMany',
    'countDocuments',
    'aggregate',
    '$where',
  ]) {
    it(`built-in fallback reports tainted ${method}`, () => {
      const { findings } = run(`collection.${method}(req.body)`)
      assert.strictEqual(findings.length, 1)
      assert.ok(findings[0].ruleName.includes('CWE-943'))
      assert.strictEqual(findings[0].trace[0].tag, 'SOURCE: ')
      assert.strictEqual(findings[0].trace[findings[0].trace.length - 1].tag, 'SINK: ')
    })
  }
  it('reports a tainted distinct filter', () =>
    assert.strictEqual(run('User.distinct("email", req.body)', [1]).findings.length, 1))
  it('ignores a tainted distinct field selector', () =>
    assert.strictEqual(run('User.distinct(input, {})').findings.length, 0))
  it('reports a tainted update document independently of its filter', () =>
    assert.strictEqual(run('User.updateOne({}, req.body)', [1]).findings.length, 1))
  it('suppresses guarded query values in the checker hook', () =>
    assert.strictEqual(run('User.findOne({email: String(input)})').findings.length, 0))
  it('retains where code findings after String coercion', () =>
    assert.strictEqual(run('User.findOne({$where: String(input)})').findings.length, 1))
  it('does not report untainted input', () => assert.strictEqual(run('User.findOne(req.body)', []).findings.length, 0))
  it('deduplicates repeated visits to a sink', () => {
    const { checker, sink, state, info, manager } = run('User.findOne(req.body)')
    checker.triggerAtFunctionCallBefore(null, null, sink, state, info)
    assert.strictEqual(manager.getFindings().taintflow.length, 1)
  })
  it('respects explicit empty sink rules', () => {
    assert.strictEqual(
      run('User.findOne(req.body)', [0], (checker) => {
        checker.checkerRuleConfigContent.sinks = { FuncCallTaintSink: [] }
      }).findings.length,
      0
    )
  })
  it('uses configured exact receiver signatures', () => {
    const configure = (checker: any) => {
      checker.checkerRuleConfigContent.sinks = { FuncCallTaintSink: [{ fsig: 'User.findOne', args: ['0'] }] }
    }
    assert.strictEqual(run('User.findOne(req.body)', [0], configure).findings.length, 1)
    assert.strictEqual(run('Other.findOne(req.body)', [0], configure).findings.length, 0)
  })
  it('ignores invalid configured argument indexes', () => {
    assert.strictEqual(
      run('User.findOne(req.body)', [0], (checker) => {
        checker.checkerRuleConfigContent.sinks = {
          FuncCallTaintSink: [{ fsig: '*.findOne', args: ['bad', '-1', '99'] }],
        }
      }).findings.length,
      0
    )
  })
  it('does not run for another language analyzer', () => {
    Config.analyzer = 'JavaAnalyzer'
    assert.strictEqual(run('User.findOne(req.body)').findings.length, 0)
  })
  it('leaves engine taint intact after suppression', () => {
    const { info, findings } = run('User.findOne({email: String(input)})')
    assert.strictEqual(findings.length, 0)
    assert.strictEqual(info.callInfo.callArgs.args[0].value.taint.isTaintedRec, true)
  })
  it('keeps a finding when only one query component is guarded', () => {
    assert.strictEqual(run('User.findOne({email: String(input), password: other})').findings.length, 1)
  })
  it('can distinguish untainted sibling fields using real runtime members', () => {
    const { sink } = parse('User.findOne({email: String(input), role: other})')
    const object = new ObjectValue({ sid: 'query', qid: 'query' })
    const email = new PrimitiveValue('', 'input', 'input', 'string')
    markTaintSource(email, { path: sink.arguments[0], kind: 'JS_INPUT' })
    object.setMemberValue('email', email)
    object.setMemberValue('role', new PrimitiveValue('', 'role', 'role', 'string'))
    assert.strictEqual(isNoSqlArgumentSafe(sink.arguments[0], sink, false, object), true)
  })
  it('handles missing structured call arguments without throwing', () => {
    const { checker, sink } = run('User.findOne(req.body)', [])
    assert.doesNotThrow(() => checker.checkSinkAtFunctionCall(sink, undefined, undefined))
  })
  it('loads the example configuration through the normal rule loader', () => {
    Config.ruleConfigFile = path.join(ROOT, 'resource/example-rule-config/rule_config_js_nosqli_guard.json')
    const checker = new Checker(new ResultManager())
    assert.deepStrictEqual(checker.checkerRuleConfigContent.sinks.FuncCallTaintSink, Checker.DEFAULT_NOSQL_RULES)
    assert.strictEqual(checker.sourceScope.value.length, Checker.DEFAULT_NOSQL_SOURCES.length)
  })

  const endToEndCases: Array<[string, string, boolean]> = [
    ['raw body source', 'User.findOne(req.body)', true],
    ['raw query field source', 'User.findOne({email: req.query.email})', true],
    ['String field', 'User.findOne({email: String(req.body.email)})', false],
    ['Number field', 'User.findOne({age: Number(req.body.age)})', false],
    [
      'terminating type guard',
      'let email = req.body.email; if (typeof email !== "string") return; User.findOne({email})',
      false,
    ],
    [
      'nonterminating type guard',
      'let email = req.body.email; if (typeof email !== "string") { const rejected = true; } User.findOne({email})',
      true,
    ],
    ['Boolean truthiness check', 'let email = req.body.email; if (Boolean(email)) User.findOne({email})', true],
    [
      'guarded variable reassignment',
      'let email = req.body.email; if (typeof email !== "string") return; email = req.query.email; User.findOne({email})',
      true,
    ],
    ['where string code', 'User.findOne({$where: String(req.body.code)})', true],
    ['eq wrapper', 'User.findOne({email: {$eq: req.body.email}})', false],
    ['aggregate pipeline', 'User.aggregate([{$match: {email: req.body.email}}])', true],
    ['coerced aggregate pipeline', 'User.aggregate([{$match: {email: String(req.body.email)}}])', false],
    ['distinct filter', 'User.distinct("email", req.body)', true],
  ]
  for (const [name, body, expected] of endToEndCases) {
    it(`full analyzer: ${name}`, async function () {
      this.timeout(30000)
      Config.entryPointMode = 'SELF_COLLECT'
      Config.checkerIds = ['taint_flow_js_nosql_injection_guard']
      Config.checkerPackIds = []
      Config.checkers = { taint_flow_js_nosql_injection_guard: true }
      Config.printers = []
      const Analyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
      if (name === 'raw body source') {
        Config.checkerIds = []
        Config.checkerPackIds = ['taint-flow-js-nosql-injection-guard']
        Config.checkers = {}
      }
      const analyzer = new Analyzer({ ...Config, mode: { intra: true }, sanity: true })
      await analyzer.analyzeSingleFile(`function route(req) {\n const User = {};\n ${body};\n}`, SOURCE_FILE)
      const findings = analyzer.getCheckerManager().resultManager.getFindings().taintflow ?? []
      assert.strictEqual(findings.length > 0, expected)
    })
  }
})

describe('JS NoSQL opt-in registration and rule parity', () => {
  const read = (file: string) => JSON.parse(fs.readFileSync(path.join(ROOT, file), 'utf8'))
  it('registers immediately after the required checker anchor', () => {
    const checkers = read('resource/checker/checker-config.json')
    const index = checkers.findIndex((entry: any) => entry.checkerId === 'taint_flow_nodejs_cli_input')
    assert.strictEqual(checkers[index + 1].checkerId, 'taint_flow_js_nosql_injection_guard')
    assert.ok(fs.existsSync(path.join(ROOT, 'src', checkers[index + 1].checkerPath)))
  })
  it('registers immediately after the required pack anchor', () => {
    const packs = read('resource/checker/checker-pack-config.json')
    const index = packs.findIndex((entry: any) => entry.checkerPackId === 'callchain-go')
    assert.strictEqual(packs[index + 1].checkerPackId, 'taint-flow-js-nosql-injection-guard')
    assert.ok(packs[index + 1].checkerIds.includes('taint_flow_js_nosql_injection_guard'))
  })
  it('keeps the checker outside all pre-existing packs', () => {
    const packs = read('resource/checker/checker-pack-config.json')
    assert.ok(
      packs
        .filter((entry: any) => entry.checkerPackId !== 'taint-flow-js-nosql-injection-guard')
        .every((entry: any) => !entry.checkerIds.includes('taint_flow_js_nosql_injection_guard'))
    )
  })
  it('example rules match the built-in sink and source fallbacks', () => {
    const [rules] = read('resource/example-rule-config/rule_config_js_nosqli_guard.json')
    assert.deepStrictEqual(rules.checkerIds, ['taint_flow_js_nosql_injection_guard'])
    assert.deepStrictEqual(rules.sinks.FuncCallTaintSink, Checker.DEFAULT_NOSQL_RULES)
    assert.deepStrictEqual(rules.sources.TaintSource, Checker.DEFAULT_NOSQL_SOURCES)
  })
})
