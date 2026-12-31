import * as assert from 'assert'
import { describe, it, beforeEach, afterEach } from 'mocha'

const Config = require('../../src/config')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const { PrimitiveValue } = require('../../src/engine/analyzer/common/value/primitive')
const { Graph } = require('../../src/util/graph')
const GoDefaultTaintChecker = require('../../src/checker/taint/go/go-default-taint-checker')
const GinTaintChecker = require('../../src/checker/taint/go/gin-taint-checker')

describe('GoDefaultTaintChecker and GinTaintChecker library entrypoint, multi-sink, and null guards', function () {
  let prevEntryPointMode: unknown
  let prevCgAlgo: unknown
  let prevMaindirPrefix: unknown
  let prevPreprocessReady: boolean

  beforeEach(function () {
    prevEntryPointMode = Config.entryPointMode
    prevCgAlgo = Config.cgAlgo
    prevMaindirPrefix = Config.maindirPrefix
    prevPreprocessReady = Boolean(BasicRuleHandler.getPreprocessReady())
    Config.entryPointMode = 'BOTH'
    Config.cgAlgo = 'CHA'
    BasicRuleHandler.setPreprocessReady(true)
  })

  afterEach(function () {
    Config.entryPointMode = prevEntryPointMode
    Config.cgAlgo = prevCgAlgo
    Config.maindirPrefix = prevMaindirPrefix
    BasicRuleHandler.setPreprocessReady(prevPreprocessReady)
  })

  it('derives callgraph boundary and custom entrypoints in GoDefaultTaintChecker even when no main() exists', function () {
    Config.maindirPrefix = 'C:\\repo\\'
    const graph = new Graph()
    const exportedFnDef = {
      id: { name: 'ServeHTTP' },
      loc: { sourcefile: 'C:\\repo\\pkg\\server.go', start: { line: 10 }, end: { line: 25 } },
    }
    const exportedFnSym = {
      vtype: 'fclos',
      parent: { vtype: 'scope' },
      ast: { node: exportedFnDef, fdef: exportedFnDef },
    }
    graph.addNode('ServeHTTP \\n[server.go : 10_25]', { funcDef: exportedFnDef, funcSymbol: exportedFnSym })

    const customFnDef = {
      id: { name: 'HandleRPC' },
      loc: { sourcefile: 'C:\\repo\\internal\\rpc\\handler.go', start: { line: 30 }, end: { line: 45 } },
    }
    const customFnSym = {
      vtype: 'fclos',
      parent: { vtype: 'scope' },
      ast: { node: customFnDef },
    }

    const checker = new GoDefaultTaintChecker(new ResultManager())
    checker.checkerRuleConfigContent = {
      entrypoints: [{ filePath: 'internal/rpc/handler.go', functionName: 'HandleRPC', attribute: 'custom-rpc' }],
    }

    const analyzer: Record<string, any> = {
      ainfo: { callgraph: graph },
      typeResolver: { resolveFinish: true },
      ruleEntrypoints: [],
      topScope: {
        context: {
          packages: {
            _field: {
              rpcPkg: {
                _field: { HandleRPC: customFnSym },
              },
            },
          },
        },
      },
    }

    checker.triggerAtStartOfAnalyze(analyzer, null, null, null, null)
    assert.strictEqual(checker.entryPoints.length, 1)
    assert.strictEqual(checker.entryPoints[0].functionName, 'ServeHTTP')
    assert.strictEqual(analyzer.ruleEntrypoints.length, 1)
    assert.strictEqual(analyzer.ruleEntrypoints[0].functionName, 'HandleRPC')
  })

  it('evaluates subsequent matching sink rules in GoDefaultTaintChecker when rule[0] checks an untainted arg index', function () {
    const checker = new GoDefaultTaintChecker(new ResultManager())
    checker.checkerRuleConfigContent = {
      sources: {},
      sinks: {
        FuncCallTaintSink: [
          // Rule 0 checks arg 0 (clean method string 'GET')
          { fsig: 'DoRequest', calleeType: '', args: ['0'], attribute: 'FirstArgRule' },
          // Rule 1 checks arg 1 (tainted target URL!)
          { fsig: 'DoRequest', calleeType: '', args: ['1'], attribute: 'SecondArgSSRF' },
        ],
      },
    }

    const cleanMethod = new PrimitiveValue('', 'GET', 'GET', 'string')
    const taintedUrl = new PrimitiveValue('', 'rawUrl', 'rawUrl', 'string')
    const srcNode = {
      type: 'Identifier',
      name: 'rawUrl',
      loc: { sourcefile: '/repo/client.go', start: { line: 8 }, end: { line: 8 } },
    }
    taintedUrl.taint.addTag('GO_INPUT')
    taintedUrl.taint.addTraceToTag('GO_INPUT', {
      file: '/repo/client.go',
      line: 8,
      node: srcNode,
      tag: 'SOURCE: ',
      affectedNodeName: 'rawUrl',
    })

    const callNode = {
      type: 'CallExpression',
      callee: { type: 'Identifier', name: 'DoRequest' },
      loc: { sourcefile: '/repo/client.go', start: { line: 14 }, end: { line: 14 } },
    }
    const entryFclos = {
      vtype: 'fclos',
      ast: { node: { loc: { sourcefile: '/repo/client.go', start: { line: 1 }, end: { line: 30 } } } },
    }

    checker.triggerAtFunctionCallBefore(
      null,
      null,
      callNode,
      { callstack: [entryFclos] },
      {
        fclos: { vtype: 'fclos', qid: 'client.DoRequest' },
        callInfo: {
          callArgs: {
            args: [
              { index: 0, kind: 'positional', value: cleanMethod },
              { index: 1, kind: 'positional', value: taintedUrl },
            ],
          },
        },
      }
    )

    const findings = checker.resultManager.getFindings().taintflow || []
    assert.strictEqual(findings.length, 1)
    assert.ok(findings[0].ruleName.includes('SecondArgSSRF'))
  })

  it('guards GinTaintChecker against undefined fclos in triggerAtFunctionCallBefore and missing entryPoint in After', function () {
    const checker = new GinTaintChecker(new ResultManager())
    assert.doesNotThrow(() => {
      checker.triggerAtStartOfAnalyze(null, null, null, null, null)
      checker.triggerAtMemberAccess(null, null, null, null, undefined)
      checker.triggerAtFunctionDefinition(null, null, null, null, undefined)
      checker.triggerAtFunctionCallBefore(null, null, { type: 'CallExpression' }, null, {
        fclos: undefined,
        callInfo: { callArgs: { args: [] } },
      })
      checker.triggerAtFunctionCallAfter(null, null, null, null, undefined)
      checker.triggerAtSymbolInterpretOfEntryPointAfter({}, null, null, null, {})
    })
  })

  it('matches Windows backslash custom ruleConfigEntryPoints in GinTaintChecker without crashing on anonymous closures', function () {
    Config.maindirPrefix = 'C:\\ginapp\\'
    const anonClos = {
      vtype: 'fclos',
      ast: { node: { loc: { sourcefile: 'C:\\ginapp\\router\\user.go' } } }, // no `id`
    }
    const targetClos = {
      vtype: 'fclos',
      parent: { vtype: 'scope' },
      ast: {
        node: {
          id: { name: 'GetProfile' },
          loc: { sourcefile: 'C:\\ginapp\\router\\user.go', start: { line: 12 }, end: { line: 20 } },
        },
      },
    }
    const checker = new GinTaintChecker(new ResultManager())
    checker.checkerRuleConfigContent = {
      entrypoints: [{ filePath: 'router/user.go', functionName: 'GetProfile', attribute: 'gin-custom' }],
    }
    const analyzer: Record<string, any> = {
      ruleEntrypoints: [],
      entryPoints: [],
      topScope: {
        context: {
          packages: {
            _field: {
              routerPkg: {
                _field: { anonClos, targetClos },
              },
            },
          },
        },
      },
    }

    checker.prepareEntryPoints(analyzer, analyzer.topScope)
    assert.strictEqual(analyzer.ruleEntrypoints.length, 1)
    assert.strictEqual(analyzer.ruleEntrypoints[0].functionName, 'GetProfile')
  })
})
