import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { afterEach, beforeEach, describe, it } from 'mocha'

const GoAnalyzer = require('../../src/engine/analyzer/golang/common/go-analyzer')
const CallgraphChecker = require('../../src/checker/callgraph/callgraph-checker')
const JavaTaintChecker = require('../../src/checker/taint/java/java-taint-abstract-checker')
const { FunctionValue } = require('../../src/engine/analyzer/common/value/function')
const { ObjectValue } = require('../../src/engine/analyzer/common/value/object')
const { SymbolValue } = require('../../src/engine/analyzer/common/value/symbolic')
const { UndefinedValue } = require('../../src/engine/analyzer/common/value/undefine')
const { PrimitiveValue } = require('../../src/engine/analyzer/common/value/primitive')
const { UnionValue } = require('../../src/engine/analyzer/common/value/union')
const MemState = require('../../src/engine/analyzer/common/memState')
const SymbolTableManager = require('../../src/engine/analyzer/common/symbol-table-manager')
const registry = require('../../src/util/global-registry')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')

function makeState(): any {
  return { pcond: [], callstack: [], brs: '', br_index: 0, binfo: {}, einfo: {} }
}

function makeHarness(callee: unknown): any {
  const analyzer = Object.create(GoAnalyzer.prototype)
  analyzer.symbolTable = registry.getGlobalSymbolTable()
  const state = makeState()
  const scope = new ObjectValue({ sid: 'scope', qid: '<pr69>.scope' })
  const argument = { type: 'Identifier', name: 'input' }
  const node = {
    type: 'NewExpression',
    callee: { type: 'Identifier', name: 'Choice' },
    arguments: [argument],
    loc: { sourcefile: 'union.go', start: { line: 1, column: 1 }, end: { line: 1, column: 10 } },
  }
  const payload = new PrimitiveValue('<pr69>', 'input', 'input', 'string')
  payload.taint.addTag('PR69_INPUT')
  const evaluated: unknown[] = []
  const built: any[] = []
  const hooks: any[] = []
  analyzer.callsiteInterpretCount = new Map()
  analyzer.processInstruction = (_scope: unknown, instruction: unknown) => {
    evaluated.push(instruction)
    if (instruction === node.callee) return callee
    assert.strictEqual(instruction, argument)
    return payload
  }
  analyzer.buildNewObject = (...args: any[]) => {
    built.push(args)
    return GoAnalyzer.prototype.buildNewObject.apply(analyzer, args)
  }
  analyzer.checkerManager = {
    checkAtNewExprAfter: (_analyzer: unknown, hookScope: any, hookNode: unknown, hookState: any, info: any) => {
      hooks.push({ scope: hookScope, node: hookNode, state: hookState, info })
    },
  }
  return {
    analyzer,
    state,
    scope,
    node,
    payload,
    evaluated,
    built,
    hooks,
    run: () => analyzer.processNewObject(scope, node, state),
  }
}

function constructor(name: string, execute?: (...args: any[]) => void): any {
  const value = new FunctionValue({ sid: name, qid: `<pr69>.${name}` })
  value.runtime = { execute }
  return value
}

function constructors(): { safe: any; vuln: any; executed: string[] } {
  const executed: string[] = []
  const safe = constructor('SafeCtor', () => executed.push('SafeCtor'))
  const vuln = constructor('VulnCtor', (object, args) => {
    executed.push('VulnCtor')
    object.value.payload = args[0]
  })
  return { safe, vuln, executed }
}

describe('Go union NewExpression regression', () => {
  let previousSymbolTable: unknown
  let previousPreprocessReady: boolean
  beforeEach(() => {
    previousSymbolTable = registry.getGlobalSymbolTable()
    previousPreprocessReady = BasicRuleHandler.getPreprocessReady()
    registry.setGlobalSymbolTable(new SymbolTableManager())
    BasicRuleHandler.setPreprocessReady(true)
  })
  afterEach(() => {
    registry.setGlobalSymbolTable(previousSymbolTable)
    BasicRuleHandler.setPreprocessReady(previousPreprocessReady)
  })
  for (const reversed of [false, true]) {
    it(`executes both constructors, hooks, and returned taint in ${reversed ? 'vulnerable/safe' : 'safe/vulnerable'} order`, () => {
      const { safe, vuln, executed } = constructors()
      const candidates = reversed ? [vuln, safe] : [safe, vuln]
      const harness = makeHarness(new UnionValue(candidates))
      const result = harness.run()
      assert.deepStrictEqual(
        executed,
        candidates.map((value) => value.sid)
      )
      assert.strictEqual(result.vtype, 'union')
      assert.strictEqual(result.value.length, 2)
      assert.strictEqual(result.taint.isTaintedRec, true)
      assert.deepStrictEqual(
        harness.hooks.map((hook: any) => hook.info.fclos),
        candidates
      )
      assert.strictEqual(
        harness.hooks.find((hook: any) => hook.info.fclos === vuln).info.ret.value.payload,
        harness.payload
      )
      assert.deepStrictEqual(harness.evaluated, [harness.node.callee, harness.node.arguments[0]])
      for (const hook of harness.hooks) {
        assert.strictEqual(hook.node, harness.node)
        assert.notStrictEqual(hook.state, harness.state)
        assert.strictEqual(hook.info.argvalues[0], harness.payload)
        assert.strictEqual(hook.info.callInfo.callArgs.args[0].value, harness.payload)
        assert.strictEqual(hook.info.pcond, hook.state.pcond)
        assert.strictEqual(hook.info.callstack, hook.state.callstack)
      }
    })
  }

  const invalidCallees: Array<[string, () => unknown]> = [
    ['empty union', () => new UnionValue([])],
    ['undefined union member', () => ({ vtype: 'union', value: [undefined] })],
    ['null union member', () => ({ vtype: 'union', value: [null] })],
    ['missing union array', () => ({ vtype: 'union' })],
    ['null union array', () => ({ vtype: 'union', value: null })],
    ['non-array union payload', () => ({ vtype: 'union', value: {} })],
    ['null callee', () => null],
    ['undefined callee', () => undefined],
    ['primitive callee', () => 1],
    ['unresolved UUID string', () => 'symuuid_missing'],
    ['undefined sentinel', () => new UndefinedValue()],
    ['primitive sentinel', () => new PrimitiveValue('', 'nil', null, 'null')],
    ['malformed object', () => ({})],
  ]
  for (const [label, makeCallee] of invalidCallees) {
    it(`returns UndefinedValue and evaluates arguments once for ${label}`, () => {
      const harness = makeHarness(makeCallee())
      const result = harness.run()
      assert.strictEqual(result?.vtype, 'undefine')
      assert.strictEqual(harness.built.length, 0)
      assert.strictEqual(harness.hooks.length, 0)
      assert.deepStrictEqual(harness.evaluated, [harness.node.callee, harness.node.arguments[0]])
    })
  }

  it('flattens nested unions and deduplicates candidates and shared unions by identity', () => {
    const { safe, vuln, executed } = constructors()
    const inner = new UnionValue([vuln, safe, vuln])
    const harness = makeHarness(new UnionValue([safe, inner, safe, inner]))
    assert.strictEqual(harness.run().value.length, 2)
    assert.deepStrictEqual(executed, ['SafeCtor', 'VulnCtor'])
    assert.strictEqual(harness.evaluated.length, 2)
  })

  it('terminates on a self-cyclic union with no candidate', () => {
    const cyclic: any = { vtype: 'union', value: [] }
    cyclic.value.push(cyclic)
    const harness = makeHarness(cyclic)
    assert.strictEqual(harness.run().vtype, 'undefine')
    assert.strictEqual(harness.built.length, 0)
  })

  it('visits valid constructors in mutually cyclic unions exactly once', () => {
    const { safe, vuln, executed } = constructors()
    const left: any = { vtype: 'union', value: [] }
    const right: any = { vtype: 'union', value: [left, vuln] }
    left.value.push(right, safe, null, undefined, 0, 'sentinel', new UndefinedValue())
    const harness = makeHarness(left)
    assert.strictEqual(harness.run().value.length, 2)
    assert.deepStrictEqual(executed, ['VulnCtor', 'SafeCtor'])
  })

  it('flattens deeply nested unions without recursive stack growth', () => {
    const { safe, executed } = constructors()
    let callee: any = safe
    for (let i = 0; i < 20000; i++) callee = { vtype: 'union', value: [callee] }
    const harness = makeHarness(callee)
    assert.strictEqual(harness.run().vtype, 'object')
    assert.deepStrictEqual(executed, ['SafeCtor'])
  })

  it('keeps a single valid constructor on the caller scope and state', () => {
    const { safe, executed } = constructors()
    const harness = makeHarness({ vtype: 'union', value: [null, safe, safe, 1] })
    assert.strictEqual(harness.run().vtype, 'object')
    assert.deepStrictEqual(executed, ['SafeCtor'])
    assert.strictEqual(harness.built[0][2], harness.state)
    assert.strictEqual(harness.built[0][4], harness.scope)
  })

  it('preserves symbolic external construction without a function definition', () => {
    const harness = makeHarness(new SymbolValue('<pr69>', { sid: 'ExternalType' }))
    assert.strictEqual(harness.run().vtype, 'object')
    assert.strictEqual(harness.built[0][0], undefined)
    assert.strictEqual(harness.hooks.length, 1)
  })

  it('continues with a later candidate when one builder returns no object', () => {
    const { safe, vuln } = constructors()
    const harness = makeHarness(new UnionValue([safe, vuln]))
    const originalBuild = harness.analyzer.buildNewObject
    harness.analyzer.buildNewObject = (...args: any[]) => (args[1] === safe ? undefined : originalBuild(...args))
    assert.strictEqual(harness.run().vtype, 'object')
    assert.strictEqual(harness.hooks.length, 1)
    assert.strictEqual(harness.hooks[0].info.fclos, vuln)
  })

  it('returns UndefinedValue when every builder returns no object', () => {
    const { safe, vuln } = constructors()
    const harness = makeHarness(new UnionValue([safe, vuln]))
    harness.analyzer.buildNewObject = () => undefined
    assert.strictEqual(harness.run()?.vtype, 'undefine')
    assert.strictEqual(harness.hooks.length, 0)
  })

  it('merges all three alternatives and isolates branch conditions and budgets', () => {
    const observations: any[] = []
    const candidates = ['First', 'Second', 'Third'].map((name) =>
      constructor(name, (_object, _args, state, _node, scope) => {
        const previous = MemState.loadForkedValue(scope.value.effect, state)
        observations.push({ state, previous, binfo: { ...state.binfo }, pcond: [...state.pcond] })
        state.binfo[name] = true
        state.pcond.push(name)
        MemState.writeValue(scope.value, 'effect', new PrimitiveValue('', name, name, 'string'), state, scope)
      })
    )
    const harness = makeHarness(new UnionValue(candidates))
    const initial = new PrimitiveValue('', 'initial', 'initial', 'string')
    harness.scope.value.effect = initial
    const originalBuild = harness.analyzer.buildNewObject
    harness.analyzer.buildNewObject = (...args: any[]) => {
      const counts = harness.analyzer.callsiteInterpretCount
      counts.set('shared', (counts.get('shared') || 0) + 1)
      return originalBuild(...args)
    }
    assert.strictEqual(harness.run().value.length, 3)
    assert.strictEqual(observations.length, 3)
    for (const observation of observations) {
      assert.ok(!['First', 'Second', 'Third'].includes(observation.previous?.raw_value))
      assert.deepStrictEqual(observation.binfo, {})
      assert.deepStrictEqual(observation.pcond, [])
    }
    assert.strictEqual(new Set(observations.map((observation) => observation.state)).size, 3)
    const effect = MemState.loadForkedValue(harness.scope.value.effect, harness.state)
    const values = (value: any): string[] => {
      if (value.vtype === 'union') return value.value.flatMap(values)
      if (value.vtype === 'BVT') return Object.values(value.children).flatMap(values)
      return [value.raw_value]
    }
    for (const name of ['First', 'Second', 'Third'])
      assert.ok(values(effect).includes(name), `missing ${name} side effect: ${values(effect)}`)
    assert.deepStrictEqual(harness.state.pcond, [])
    assert.deepStrictEqual(harness.state.binfo, {})
    assert.strictEqual(harness.analyzer.callsiteInterpretCount.get('shared'), 1)
  })
})

// A bounded getter turns the original infinite loop into a deterministic test
// failure. The fixed traversals read each distinct chain node at most once.
function link(owner: any, key: string, next: any, reads: { count: number }, limit: number): void {
  Object.defineProperty(owner, key, {
    get: () => {
      if (++reads.count > limit) throw new Error(`unguarded ${key} cycle exceeded ${limit} reads`)
      return next
    },
  })
}

describe('Callgraph parent cycle guard', () => {
  const checker = Object.create(CallgraphChecker.prototype)

  it('preserves namespace order for an acyclic parent chain', () => {
    const outer = { vtype: 'modScope', name: 'pkg' }
    const inner = { vtype: 'object', sid: 'Receiver', parent: outer }
    assert.strictEqual(
      checker.prettyPrint({ vtype: 'fclos', name: 'Run', parent: inner }, null, {}),
      'pkg.Receiver.Run'
    )
  })

  it('stops at an unsupported parent type without adding its name', () => {
    assert.strictEqual(
      checker.prettyPrint({ vtype: 'fclos', name: 'Run', parent: { vtype: 'class', name: 'Ignored' } }, null, {}),
      'Run'
    )
  })

  it('terminates a self-cycle after one parent visit', () => {
    const parent = { vtype: 'object', name: 'Owner' }
    const reads = { count: 0 }
    link(parent, 'parent', parent, reads, 2)
    assert.strictEqual(checker.prettyPrint({ vtype: 'fclos', name: 'Run', parent }, null, {}), 'Owner.Run')
    assert.strictEqual(reads.count, 1)
  })

  it('terminates a multi-node cycle and visits its prefix only once', () => {
    const first = { vtype: 'object', name: 'First' }
    const second = { vtype: 'symbol', name: 'Second' }
    const reads = { count: 0 }
    link(first, 'parent', second, reads, 3)
    link(second, 'parent', first, reads, 3)
    assert.strictEqual(
      checker.prettyPrint({ vtype: 'fclos', name: 'Run', parent: first }, null, {}),
      'Second.First.Run'
    )
    assert.strictEqual(reads.count, 2)
  })
})

function javaFixture(): any {
  const checker = Object.create(JavaTaintChecker.prototype)
  const parent = { sid: 'Service', qid: 'pkg.Service', ast: { node: { _meta: { isInterface: true } } } }
  const entry = { vtype: 'fclos', parent }
  const method = { vtype: 'fclos', sid: 'run' }
  const implementation: any = { sid: 'Impl', qid: 'pkg.Impl', value: { run: method } }
  const analyzer = { classMap: new Map([['Impl', implementation]]) }
  return {
    checker,
    parent,
    entry,
    method,
    implementation,
    analyzer,
    run: () => checker.resolveInterfaceEntryPoint(entry, 'run', analyzer),
  }
}

describe('Java interface entrypoint super cycle guard', () => {
  it('resolves an acyclic indirect implementation by identity', () => {
    const fixture = javaFixture()
    fixture.implementation.super = { super: fixture.parent }
    assert.deepStrictEqual(fixture.run(), [fixture.method])
  })

  it('retains qualified-name matching and ignores inherited methods', () => {
    const fixture = javaFixture()
    fixture.implementation.super = { qid: fixture.parent.qid }
    assert.deepStrictEqual(fixture.run(), [fixture.method])
    fixture.method.inherited = true
    assert.deepStrictEqual(fixture.run(), [fixture.entry])
  })

  it('preserves the entrypoint when an acyclic hierarchy has no match', () => {
    const fixture = javaFixture()
    fixture.implementation.super = { qid: 'pkg.Unrelated' }
    assert.deepStrictEqual(fixture.run(), [fixture.entry])
  })

  it('terminates a nonmatching self-cycle', () => {
    const fixture = javaFixture()
    const cyclic = { qid: 'pkg.Other' }
    const reads = { count: 0 }
    link(cyclic, 'super', cyclic, reads, 2)
    fixture.implementation.super = cyclic
    assert.deepStrictEqual(fixture.run(), [fixture.entry])
    assert.strictEqual(reads.count, 1)
  })

  it('continues to later implementations after a nonmatching multi-node cycle', () => {
    const fixture = javaFixture()
    const first = { qid: 'pkg.First' }
    const second = { qid: 'pkg.Second' }
    const reads = { count: 0 }
    link(first, 'super', second, reads, 3)
    link(second, 'super', first, reads, 3)
    fixture.implementation.super = first
    fixture.analyzer.classMap.set('Valid', { sid: 'Valid', super: fixture.parent, value: { run: fixture.method } })
    assert.deepStrictEqual(fixture.run(), [fixture.method])
    assert.strictEqual(reads.count, 2)
  })

  it('finds the target before a repeated super and keeps per-class visited sets', () => {
    const fixture = javaFixture()
    const shared = { super: fixture.parent }
    fixture.parent.super = shared
    fixture.implementation.super = shared
    const other = { vtype: 'fclos', sid: 'otherRun' }
    fixture.analyzer.classMap.set('Other', { sid: 'Other', super: shared, members: new Map([['run', other]]) })
    assert.deepStrictEqual(fixture.run(), [fixture.method, other])
  })
})

describe('Go CLI with the real uast4go parser', function () {
  this.timeout(120000)
  const root = path.resolve(__dirname, '../..')
  const sdk = process.env.PR69_UAST_SDK || path.join(root, 'deps')
  const enabled = process.platform === 'linux' && fs.existsSync(path.join(sdk, 'uast4go/uast4go'))

  ;(enabled ? it : it.skip)('scans struct allocations and preserves a tainted field finding', () => {
    const artifacts = path.join(root, 'logs/pr69-validation-artifacts/cli')
    const input = path.join(artifacts, 'input')
    const output = path.join(artifacts, 'report')
    const ruleFile = path.join(artifacts, 'rules.json')
    fs.mkdirSync(input, { recursive: true })
    fs.writeFileSync(path.join(input, 'go.mod'), 'module example.test/pr69\n\ngo 1.24\n')
    fs.writeFileSync(
      ruleFile,
      JSON.stringify([
        {
          checkerIds: ['taint_flow_go_input'],
          sources: {
            FuncCallReturnValueTaintSource: [{ fsig: '__taint_src', scopeFile: 'all', scopeFunc: 'all' }],
          },
          sinks: {
            FuncCallTaintSink: [{ fsig: '__taint_sink', args: ['0'], attribute: 'GoStructFieldSink' }],
          },
          sanitizers: {},
        },
      ])
    )
    fs.writeFileSync(
      path.join(input, 'allocation.go'),
      `package main
type SafeCtor struct { Value string }
type VulnCtor struct { Value string }
func __taint_src() string { return "" }
func __taint_sink(value string) {}
func main() {
  src := __taint_src()
  safe := &SafeCtor{Value: "clean"}
  vuln := &VulnCtor{Value: src}
  __taint_sink(safe.Value)
  __taint_sink(vuln.Value)
}
`
    )
    fs.rmSync(output, { recursive: true, force: true })
    const command = [
      '--require',
      'tsx/cjs',
      'src/main.ts',
      input,
      '--language',
      'go',
      '--analyzer',
      'GoAnalyzer',
      '--checkerIds',
      'taint_flow_go_input',
      '--ruleConfigFile',
      ruleFile,
      '--uastSDKPath',
      sdk,
      '--report',
      output,
      '--entrypointMode',
      'SELF_COLLECT',
      '--workerCount',
      '1',
    ]
    const result = spawnSync(process.execPath, command, {
      cwd: root,
      encoding: 'utf8',
      timeout: 100000,
      maxBuffer: 16 * 1024 * 1024,
      env: process.env,
    })
    fs.writeFileSync(path.join(artifacts, 'scan.log'), `${result.stdout}\n${result.stderr}\nexit=${result.status}\n`)
    assert.ifError(result.error)
    assert.strictEqual(result.status, 0, `${result.stdout}\n${result.stderr}`)
    const reports = fs.readdirSync(output).filter((name) => name.endsWith('.sarif'))
    assert.ok(reports.length > 0, 'CLI must emit SARIF')
    const findings = reports.flatMap((name) =>
      JSON.parse(fs.readFileSync(path.join(output, name), 'utf8')).runs.flatMap((run: any) => run.results || [])
    )
    assert.ok(findings.length > 0, 'scan must report the tainted struct field')
    const lines = findings.map((finding: any) => finding.locations?.[0]?.physicalLocation?.region?.startLine)
    assert.ok(lines.includes(11), `expected tainted sink line 11, received ${lines}`)
    assert.ok(!lines.includes(10), 'clean constructor field must not be reported')
  })
})
