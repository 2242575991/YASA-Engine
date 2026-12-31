import * as assert from 'assert'
import { afterEach, beforeEach, describe, it } from 'mocha'
import { Graph as BiGraph } from '../../src/util/bigraph'

const Config = require('../../src/config')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const CobraCommandChecker = require('../../src/checker/taint/go/cobra-command-checker')
const GinDefaultTaintChecker = require('../../src/checker/taint/go/gin-default-taint-checker')

describe('BiGraph query immutability and Cobra/GinDefault checker guards', () => {
  let prevEntryPointMode: unknown
  let prevMaindirPrefix: unknown

  beforeEach(() => {
    prevEntryPointMode = Config.entryPointMode
    prevMaindirPrefix = Config.maindirPrefix
  })

  afterEach(() => {
    Config.entryPointMode = prevEntryPointMode
    Config.maindirPrefix = prevMaindirPrefix
  })

  it('does not mutate unregistered vertices when calling BiGraph.hasVertex, hasEdge, onsucc, or onprec', () => {
    const g = new (BiGraph as any)()
    const registered = { attr: Object.assign(Object.create(null), { pp: () => 'A' }) }
    const unregistered = { attr: Object.assign(Object.create(null), { pp: () => 'B' }) }

    g.addVertex(registered)
    assert.strictEqual(g.hasVertex(registered), registered)
    assert.strictEqual(g.hasVertex(unregistered), undefined)
    assert.strictEqual(unregistered.attr.node_id, undefined)
    assert.strictEqual(g.id2node.length, 1)

    assert.strictEqual(g.hasEdge(registered, unregistered), false)
    assert.strictEqual(g.hasEdge(unregistered, registered), false)
    assert.strictEqual(unregistered.attr.node_id, undefined)

    let succCalled = false
    let precCalled = false
    g.onsucc(unregistered, () => {
      succCalled = true
    })
    g.onprec(unregistered, () => {
      precCalled = true
    })
    assert.strictEqual(succCalled, false)
    assert.strictEqual(precCalled, false)

    g.addEdge(registered, unregistered)
    assert.strictEqual(g.hasVertex(unregistered), unregistered)
    assert.strictEqual(g.hasEdge(registered, unregistered), true)
  })

  it('guards cobraCommandChecker against null-prototype initField, missing ast.fdef, and empty info.entryPoint', () => {
    Config.entryPointMode = 'SELF_COLLECT'
    const checker = new CobraCommandChecker(new ResultManager())

    assert.strictEqual(checker.ifIgnoreEntryPoint(null), true)
    assert.strictEqual(checker.ifIgnoreEntryPoint({ ast: {} }), true)

    const runFclos = {
      vtype: 'fclos',
      sid: 'runCmd',
      ast: {
        node: {
          type: 'FunctionDefinition',
          id: { name: 'runCmd' },
          loc: { sourcefile: 'cmd/root.go', start: { line: 30 }, end: { line: 40 } },
        },
      },
    }
    const nullProtoFields = Object.create(null)
    nullProtoFields.RunE = runFclos

    const analyzer: any = {}
    assert.doesNotThrow(() => {
      checker.triggerAtVariableDeclaration(analyzer, null, null, null, {
        initVal: {
          qid: 'github.com/spf13/cobra.Command<instance_1>',
          members: new Map([['RunE', runFclos]]),
          value: nullProtoFields,
        },
      })
      checker.triggerAtSymbolInterpretOfEntryPointAfter(analyzer, null, null, null, {})
      checker.triggerAtSymbolInterpretOfEntryPointAfter(analyzer, null, null, null, {
        entryPoint: { functionName: 'main' },
      })
    })
    assert.strictEqual(analyzer.entryPoints.length, 1)
  })

  it('retains all deduplicated custom GinDefaultTaintChecker entrypoints and matches Windows backslash sourcefiles', () => {
    Config.entryPointMode = 'ONLY_CUSTOM'
    Config.maindirPrefix = 'C:\\ginapp'

    const fdef1 = {
      type: 'FunctionDefinition',
      id: { name: 'HandlePay' },
      loc: { sourcefile: 'C:\\ginapp\\api\\v1\\pay.go', start: { line: 10 }, end: { line: 20 } },
    }
    const fdef2 = {
      type: 'FunctionDefinition',
      id: { name: 'HandlePay' },
      loc: { sourcefile: 'C:\\ginapp\\api\\v2\\api\\v1\\pay.go', start: { line: 30 }, end: { line: 45 } },
    }
    const fclos1 = { vtype: 'fclos', sid: 'HandlePay', ast: { node: fdef1, fdef: fdef1 } }
    const fclos2 = { vtype: 'fclos', sid: 'HandlePay', ast: { node: fdef2, fdef: fdef2 } }

    const packages = {
      _field: {
        pkg1: { _field: { h1: fclos1 } },
        pkg2: { _field: { h2: fclos2 } },
      },
    }

    const checker = new GinDefaultTaintChecker(new ResultManager())
    checker.checkerRuleConfigContent = {
      entrypoints: [{ filePath: 'api/v1/pay.go', functionName: 'HandlePay', attribute: 'HTTP' }],
    }

    const analyzer: any = {
      topScope: { context: { packages } },
    }
    checker.prepareEntryPoints(analyzer, analyzer.topScope)
    assert.strictEqual(analyzer.ruleEntrypoints.length, 2)

    checker.prepareEntryPoints(analyzer, analyzer.topScope)
    assert.strictEqual(analyzer.ruleEntrypoints.length, 2)
  })

  it('guards GinDefaultTaintChecker triggers when fclos, info, or entryPoint are undefined', () => {
    const checker = new GinDefaultTaintChecker(new ResultManager())
    assert.doesNotThrow(() => {
      checker.triggerAtStartOfAnalyze(null, null, null, null, null)
      checker.triggerAtFunctionCallBefore(null, null, { type: 'CallExpression' }, {}, { fclos: undefined })
      checker.triggerAtSymbolInterpretOfEntryPointAfter(null, null, null, null, {})
    })
  })
})
