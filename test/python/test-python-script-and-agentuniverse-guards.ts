import * as assert from 'assert'
import { describe, it, beforeEach, afterEach } from 'mocha'

const Config = require('../../src/config')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const { PrimitiveValue } = require('../../src/engine/analyzer/common/value/primitive')
const entryPointConfig = require('../../src/engine/analyzer/common/entrypoint/current-entrypoint')
const ScriptTaintChecker = require('../../src/checker/taint/python/script-taint-checker')
const AgentUniverseTaintChecker = require('../../src/checker/taint/python/agentuniverse-taint-checker')

function makeCarrier(label: string): InstanceType<typeof PrimitiveValue> {
  return new PrimitiveValue('', label, label, 'string')
}

function makeGetDataNode(args: unknown[] = []): Record<string, unknown> {
  return {
    type: 'CallExpression',
    callee: {
      type: 'MemberAccess',
      object: { type: 'Identifier', name: 'input_object' },
      property: { type: 'Identifier', name: 'get_data' },
    },
    arguments: args,
    loc: { sourcefile: '/repo/agent.py', start: { line: 12 }, end: { line: 12 } },
  }
}

describe('Python Script & AgentUniverse taint checker guards', function () {
  let prevEntryPointMode: unknown
  let prevPreprocessReady: boolean
  let prevCurrentEntryPoint: unknown

  beforeEach(function () {
    prevEntryPointMode = Config.entryPointMode
    prevPreprocessReady = Boolean(BasicRuleHandler.getPreprocessReady())
    prevCurrentEntryPoint = entryPointConfig.getCurrentEntryPoint()
    Config.entryPointMode = 'BOTH'
    BasicRuleHandler.setPreprocessReady(true)
  })

  afterEach(function () {
    Config.entryPointMode = prevEntryPointMode
    BasicRuleHandler.setPreprocessReady(prevPreprocessReady)
    entryPointConfig.setCurrentEntryPoint(prevCurrentEntryPoint)
  })

  it('normalizes Windows drive-letter casing in isSkillPythonScriptPath and prevents workspace-root false positives', function () {
    assert.strictEqual(
      ScriptTaintChecker.isSkillPythonScriptPath('c:\\repo\\.codex\\skills\\demo\\run.py', 'C:\\repo'),
      true
    )
    // Workspace root itself sits inside a `.skills` parent directory, while the target file is in `tools/run.py`
    assert.strictEqual(
      ScriptTaintChecker.isSkillPythonScriptPath(
        'c:\\Users\\dev\\.skills\\my_project\\tools\\run.py',
        'C:\\Users\\dev\\.skills\\my_project'
      ),
      false
    )
  })

  it('marks bare Python builtin QIDs (input / open / os.getenv) and tolerates nullish trigger info', function () {
    const checker = new ScriptTaintChecker(new ResultManager())
    assert.doesNotThrow(() => {
      checker.triggerAtFunctionCallAfter(null, null, null, null, undefined)
      checker.triggerAtMemberAccess(null, null, null, null, undefined)
    })

    for (const qid of ['input', 'open', 'io.open', 'os.getenv']) {
      const ret = makeCarrier(qid)
      checker.triggerAtFunctionCallAfter(
        null,
        null,
        { type: 'CallExpression', loc: { sourcefile: '/repo/cli.py', start: { line: 4 }, end: { line: 4 } } },
        null,
        { fclos: { qid }, ret }
      )
      assert.strictEqual(ret.taint.containsTag('PYTHON_INPUT'), true, `expected ${qid} to be marked PYTHON_INPUT`)
    }

    // Unrelated function ending in `input` without a dot boundary must NOT match
    const nonSource = makeCarrier('sanitize_input')
    checker.triggerAtFunctionCallAfter(
      null,
      null,
      { type: 'CallExpression', loc: { sourcefile: '/repo/cli.py', start: { line: 6 }, end: { line: 6 } } },
      null,
      { fclos: { qid: 'sanitize_input' }, ret: nonSource }
    )
    assert.strictEqual(nonSource.taint.containsTag('PYTHON_INPUT'), false)
  })

  it('filters AgentUniverse metadata keys resolved through YASA CallInfo.callArgs (constant identifier & keyword arg)', function () {
    const checker = new AgentUniverseTaintChecker(new ResultManager())
    entryPointConfig.setCurrentEntryPoint({ framework: 'agentuniverse' })
    const executeScope = { ast: { fdef: { id: { name: 'execute' } } } }

    // 1. Metadata key passed via identifier constant (`input_object.get_data(TRACE_KEY)`), evaluated in callInfo.callArgs
    const traceRet = makeCarrier('trace_val')
    checker.triggerAtFunctionCallAfter(
      null,
      executeScope,
      makeGetDataNode([{ type: 'Identifier', name: 'TRACE_KEY' }]),
      null,
      {
        fclos: { qid: 'agentuniverse.agent.input_object.InputObject.get_data' },
        ret: traceRet,
        callInfo: {
          callArgs: {
            args: [{ index: 0, kind: 'positional', value: makeCarrier('trace_id') }],
          },
        },
      }
    )
    assert.strictEqual(traceRet.taint.containsTag('PYTHON_INPUT'), false)

    // 2. Metadata key passed via keyword argument (`input_object.get_data(key='timestamp')`)
    const tsRet = makeCarrier('ts_val')
    checker.triggerAtFunctionCallAfter(
      null,
      executeScope,
      makeGetDataNode([{ type: 'VariableDeclaration', name: 'key', init: { type: 'Identifier', name: 'TS_KEY' } }]),
      null,
      {
        fclos: { qid: 'agentuniverse.agent.input_object.InputObject.get_data' },
        ret: tsRet,
        callInfo: {
          callArgs: {
            args: [{ index: 0, kind: 'keyword', name: 'key', value: makeCarrier('timestamp') }],
          },
        },
      }
    )
    assert.strictEqual(tsRet.taint.containsTag('PYTHON_INPUT'), false)

    // 3. User query key (`input_object.get_data(QUERY_KEY)` -> 'query') IS marked tainted
    const queryRet = makeCarrier('query_val')
    checker.triggerAtFunctionCallAfter(
      null,
      executeScope,
      makeGetDataNode([{ type: 'Identifier', name: 'QUERY_KEY' }]),
      null,
      {
        fclos: { qid: 'agentuniverse.agent.input_object.InputObject.get_data' },
        ret: queryRet,
        callInfo: {
          callArgs: {
            args: [{ index: 0, kind: 'positional', value: makeCarrier('query') }],
          },
        },
      }
    )
    assert.strictEqual(queryRet.taint.containsTag('PYTHON_INPUT'), true)
  })

  it('handles cyclic symbol graphs and nested closures in AgentUniverseTaintChecker without exponential blowup or crash', function () {
    const checker = new AgentUniverseTaintChecker(new ResultManager())
    entryPointConfig.setCurrentEntryPoint(null)

    assert.doesNotThrow(() => {
      checker.triggerAtFunctionCallAfter(null, null, null, null, undefined)
    })

    // Construct a strongly connected cyclic symbol graph where every 5-branch field loops back,
    // plus an AU evidence node reachable via `_base`, and a nested helper inside `customized_execute`.
    const outerLifecycle = { ast: { fdef: { id: { name: 'customized_execute' } } } }
    const midClosure = { ast: { fdef: { id: { name: 'inner_helper' } } }, parent: outerLifecycle }
    const leafScope: Record<string, unknown> = { ast: { fdef: { id: { name: 'lambda_fn' } } }, parent: midClosure }

    const cyclicFclos: Record<string, unknown> = { sid: 'get_data' }
    const cyclicPeer: Record<string, unknown> = { sid: 'peer' }
    cyclicFclos.parent = cyclicPeer
    cyclicFclos._this = cyclicPeer
    cyclicFclos.object = cyclicPeer
    cyclicFclos.rtype = cyclicPeer
    cyclicPeer.parent = cyclicFclos
    cyclicPeer._this = cyclicFclos
    cyclicPeer.object = cyclicFclos
    cyclicPeer.rtype = cyclicFclos
    cyclicPeer._base = { qid: 'pkg.agentuniverse.InputObject' }

    const ret = makeCarrier('prompt')
    const startMs = Date.now()
    checker.triggerAtFunctionCallAfter(null, leafScope, makeGetDataNode([{ type: 'Literal', value: 'prompt' }]), null, {
      fclos: cyclicFclos,
      ret,
      callInfo: { callArgs: { args: [] } },
    })
    const elapsedMs = Date.now() - startMs
    assert.strictEqual(ret.taint.containsTag('PYTHON_INPUT'), true)
    assert.ok(elapsedMs < 200, `cyclic AU evidence check took too long (${elapsedMs}ms)`)
  })
})
