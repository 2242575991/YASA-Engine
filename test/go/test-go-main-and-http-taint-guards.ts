import * as assert from 'assert'
import { describe, it, beforeEach, afterEach } from 'mocha'

const Config = require('../../src/config')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const { PrimitiveValue } = require('../../src/engine/analyzer/common/value/primitive')
const GoEntryPoint = require('../../src/engine/analyzer/golang/common/entrypoint-collector/go-default-entrypoint')
const GoHttpEntryPoint = require('../../src/engine/analyzer/golang/common/entrypoint-collector/go-http-default-entrypoint')
const MainEntrypointCollectChecker = require('../../src/checker/taint/go/main-entrypoint-collect-checker')
const GoHttpTaintChecker = require('../../src/checker/taint/go/go-http-taint-checker')

describe('Go MainEntrypointCollectChecker and GoHttpTaintChecker entrypoint & source guards', function () {
  let prevEntryPointMode: unknown
  let prevPreprocessReady: boolean

  beforeEach(function () {
    prevEntryPointMode = Config.entryPointMode
    prevPreprocessReady = Boolean(BasicRuleHandler.getPreprocessReady())
    Config.entryPointMode = 'BOTH'
    BasicRuleHandler.setPreprocessReady(true)
  })

  afterEach(function () {
    Config.entryPointMode = prevEntryPointMode
    BasicRuleHandler.setPreprocessReady(prevPreprocessReady)
  })

  it('preserves distinct multi-package Go main closures with ast.node (without ast.fdef) and prevents duplicate accumulation', function () {
    const origGetMain = GoEntryPoint.getMainEntryPoints
    const mainNodeA = {
      id: { name: 'main' },
      loc: { sourcefile: '/repo/cmd/api/main.go', start: { line: 10 }, end: { line: 20 } },
    }
    const mainNodeB = {
      id: { name: 'main' },
      loc: { sourcefile: '/repo/cmd/worker/main.go', start: { line: 8 }, end: { line: 18 } },
    }
    const mainClosA = { vtype: 'fclos', qid: 'cmd/api.main', ast: { node: mainNodeA } }
    const mainClosB = { vtype: 'fclos', qid: 'cmd/worker.main', ast: { node: mainNodeB } }

    GoEntryPoint.getMainEntryPoints = () => [mainClosA, mainClosB, mainClosA]
    try {
      const checker = new MainEntrypointCollectChecker(new ResultManager())
      const analyzer: Record<string, any> = { topScope: { context: { packages: {} } } }
      checker.triggerAtStartOfAnalyze(analyzer, null, null, null, null)
      assert.strictEqual(analyzer.mainEntryPoints.length, 2)

      // Calling prepareEntryPoints a second time must reset rather than double-accumulate
      checker.triggerAtStartOfAnalyze(analyzer, null, null, null, null)
      assert.strictEqual(analyzer.mainEntryPoints.length, 2)
    } finally {
      GoEntryPoint.getMainEntryPoints = origGetMain
    }
  })

  it('tolerates missing topScope/packages in MainEntrypointCollectChecker without throwing', function () {
    const checker = new MainEntrypointCollectChecker(new ResultManager())
    assert.doesNotThrow(() => {
      checker.triggerAtStartOfAnalyze(null, null, null, null, null)
      checker.triggerAtStartOfAnalyze({ topScope: {} }, null, null, null, null)
    })
  })

  it('merges FuncCallArgTaintSource and deduplicates repeated prepareEntryPoints runs in GoHttpTaintChecker', function () {
    const origGetHttp = GoHttpEntryPoint.getGoHttpEntryPointAndSource
    GoHttpEntryPoint.getGoHttpEntryPointAndSource = () => ({
      TaintSource: [{ className: '*http.Request', path: 'URL', kind: 'GO_INPUT' }],
      FuncCallArgTaintSource: [{ fsig: 'DecodeRequest', args: [0], kind: 'GO_INPUT' }],
      FuncCallReturnValueTaintSource: [{ calleeType: '*http.Request', fsig: 'FormValue', kind: 'GO_INPUT' }],
    })
    try {
      const checker = new GoHttpTaintChecker(new ResultManager())
      checker.checkerRuleConfigContent = undefined as any
      checker.prepareEntryPoints({}, {})
      checker.prepareEntryPoints({}, {})

      assert.strictEqual(checker.checkerRuleConfigContent.sources.TaintSource.length, 1)
      assert.strictEqual(checker.checkerRuleConfigContent.sources.FuncCallArgTaintSource.length, 1)
      assert.strictEqual(checker.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource.length, 1)
    } finally {
      GoHttpEntryPoint.getGoHttpEntryPointAndSource = origGetHttp
    }
  })

  it('marks chained r.URL.Query().Get(...) with string *net/http.Request definiteType and tolerates nullish info', function () {
    const checker = new GoHttpTaintChecker(new ResultManager())
    assert.doesNotThrow(() => {
      checker.triggerAtMemberAccess(null, null, null, null, undefined)
      checker.triggerAtIdentifier(null as any, null as any, null as any, null as any, undefined as any)
      checker.triggerAtFunctionCallAfter(null, null, null, null, undefined)
      checker.triggerAtFunctionDefinition(null, null, null, null, undefined)
    })

    const retVal = new PrimitiveValue('', 'q', 'q', 'string')
    const chainedGetNode = {
      type: 'CallExpression',
      callee: {
        type: 'MemberAccess',
        object: { type: 'CallExpression' },
        property: { type: 'Identifier', name: 'Get' },
      },
      loc: { sourcefile: '/repo/handler.go', start: { line: 15 }, end: { line: 15 } },
    }
    checker.triggerAtFunctionCallAfter(null, null, chainedGetNode, null, {
      fclos: { rtype: { definiteType: '*net/http.Request' } },
      ret: retVal,
    })
    assert.strictEqual(retVal.taint.containsTag('GO_INPUT'), true)
  })
})
