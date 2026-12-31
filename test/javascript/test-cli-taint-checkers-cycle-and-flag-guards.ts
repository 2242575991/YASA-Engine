import * as assert from 'assert'
import { describe, it, beforeEach, afterEach } from 'mocha'

const Config = require('../../src/config')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const { PrimitiveValue } = require('../../src/engine/analyzer/common/value/primitive')
const GoCliTaintChecker = require('../../src/checker/taint/go/go-cli-taint-checker')
const NodejsCliTaintChecker = require('../../src/checker/taint/js/nodejs-cli-taint-checker')

function makeCarrier(name: string): InstanceType<typeof PrimitiveValue> {
  return new PrimitiveValue('', name, name, 'string')
}

describe('Go & Node.js CLI taint checker cycle, flag, and Windows path guards', function () {
  let prevAnalyzer: unknown
  let prevLanguage: unknown
  let prevEntryPointMode: unknown
  let prevPreprocessReady: boolean

  beforeEach(function () {
    prevAnalyzer = Config.analyzer
    prevLanguage = Config.language
    prevEntryPointMode = Config.entryPointMode
    prevPreprocessReady = Boolean(BasicRuleHandler.getPreprocessReady())
    Config.entryPointMode = 'BOTH'
    BasicRuleHandler.setPreprocessReady(true)
  })

  afterEach(function () {
    Config.analyzer = prevAnalyzer
    Config.language = prevLanguage
    Config.entryPointMode = prevEntryPointMode
    BasicRuleHandler.setPreprocessReady(prevPreprocessReady)
  })

  it('prevents stack overflow on cyclic fclos.object graphs in NodejsCliTaintChecker.hasModuleEvidence', function () {
    const cyclicA: Record<string, unknown> = { sid: 'wrapperA' }
    const cyclicB: Record<string, unknown> = { sid: 'wrapperB' }
    cyclicA.object = cyclicB
    cyclicB.object = cyclicA

    assert.strictEqual(NodejsCliTaintChecker.hasModuleEvidence(cyclicA, new Set(['minimist'])), false)

    // Cycle that eventually reaches real module evidence before closing the loop
    const cyclicWithMinimist: Record<string, unknown> = { sid: 'outer' }
    const innerMinimist: Record<string, unknown> = { moduleName: 'minimist', object: cyclicWithMinimist }
    cyclicWithMinimist.object = innerMinimist
    assert.strictEqual(NodejsCliTaintChecker.hasModuleEvidence(cyclicWithMinimist, new Set(['minimist'])), true)
  })

  it('matches package.json bin/scripts on Windows paths with mixed drive-letter casing and tolerates nullish info', function () {
    Config.analyzer = 'JavaScriptAnalyzer'
    Config.language = 'javascript'

    assert.strictEqual(
      NodejsCliTaintChecker.hasCliEntrypointEvidence(
        { filePath: 'c:\\workspace\\demo-cli\\src\\index.ts' },
        { bin: { demo: './src/index.ts' } },
        'C:\\workspace\\demo-cli'
      ),
      true
    )

    const checker = new NodejsCliTaintChecker(new ResultManager())
    assert.doesNotThrow(() => {
      checker.triggerAtStartOfAnalyze({ fileManager: {} }, null, null, null, null)
      checker.triggerAtMemberAccess(null, null, null, null, undefined)
      checker.triggerAtFunctionCallBefore(null, null, null, null, undefined)
      checker.triggerAtFunctionCallAfter(null, null, null, null, undefined)
    })
  })

  it('marks extended Cobra/pflag getters, Var bindings, and Go stdlib flag.Arg/flag.Args as GO_INPUT sources', function () {
    const checker = new GoCliTaintChecker(new ResultManager())
    checker.checkerRuleConfigContent = {
      sources: {},
      sinks: {
        FuncCallTaintSink: [{ fsig: 'exec.CommandContext', calleeType: '', args: ['*'] }],
      },
    }

    // Nullish safety guards
    assert.doesNotThrow(() => {
      checker.triggerAtSymbolInterpretOfEntryPointBefore({}, null, null, null, undefined)
      checker.triggerAtFunctionCallBefore(null, null, null, null, undefined)
      checker.triggerAtFunctionCallAfter(null, null, null, null, undefined)
      checker.triggerAtMemberAccess(null, null, null, null, undefined)
    })

    // 1. Extended pflag getter: GetStringArray + GetStringToString
    for (const getter of ['GetStringArray', 'GetStringToString', 'GetInt64']) {
      const val = makeCarrier(getter)
      checker.triggerAtFunctionCallAfter(
        null,
        null,
        {
          type: 'CallExpression',
          callee: {
            type: 'MemberAccess',
            object: { type: 'Identifier', name: 'flags' },
            property: { type: 'Identifier', name: getter },
          },
        },
        null,
        { ret: val }
      )
      assert.strictEqual(val.taint.containsTag('GO_INPUT'), true, `expected ${getter} to be marked GO_INPUT`)
    }

    // 2. Extended Var binding: StringArrayVarP
    const boundSlice = makeCarrier('headers')
    checker.triggerAtFunctionCallBefore(
      null,
      null,
      {
        type: 'CallExpression',
        callee: {
          type: 'MemberAccess',
          object: { type: 'Identifier', name: 'flags' },
          property: { type: 'Identifier', name: 'StringArrayVarP' },
        },
      },
      null,
      {
        callInfo: {
          callArgs: {
            args: [{ index: 0, kind: 'positional', value: boundSlice }],
          },
        },
      }
    )
    assert.strictEqual(boundSlice.taint.containsTag('GO_INPUT'), true)

    // 3. Go stdlib flag.Arg(0) and flag.Args()
    for (const fn of ['Arg', 'Args']) {
      const stdVal = makeCarrier(`flag.${fn}`)
      checker.triggerAtFunctionCallAfter(
        null,
        null,
        {
          type: 'CallExpression',
          callee: {
            type: 'MemberAccess',
            object: { type: 'Identifier', name: 'flag' },
            property: { type: 'Identifier', name: fn },
          },
        },
        null,
        { fclos: { qid: `flag.${fn}` }, ret: stdVal }
      )
      assert.strictEqual(stdVal.taint.containsTag('GO_INPUT'), true, `expected flag.${fn} to be marked GO_INPUT`)
    }
  })
})
