import assert from 'assert'
import { jsCallSummaryPolicy } from '../../src/engine/analyzer/common/call-summary/language/javascript'
import { pythonCallSummaryPolicy } from '../../src/engine/analyzer/common/call-summary/language/python'
import {
  applyCallSummaryReplayDelta,
  buildCallSummaryReplayReturn,
  captureCallSummarySideEffectSnapshot,
} from '../../src/engine/analyzer/common/call-summary/adapter'

describe('call-summary JS/Python language policy parent-cycle and taint-flag guards', () => {
  it('terminates on cyclic AST parent chains in jsCallSummaryPolicy and falls back to callInfo.callsiteNode', () => {
    const parenA: any = { type: 'ParenthesizedExpression' }
    const parenB: any = { type: 'ChainExpression', parent: parenA }
    parenA.parent = parenB
    const callNode: any = {
      type: 'CallExpression',
      callee: { type: 'Identifier', name: 'fn' },
      parent: parenA,
    }

    const ctx: any = {
      scope: { qid: 'app.service.run' },
      fclos: { vtype: 'fclos' },
      callInfo: {
        callArgs: { args: [] },
        callsiteNode: callNode,
      },
      state: {},
    }

    assert.strictEqual(jsCallSummaryPolicy.getCallNode?.(ctx), callNode)
    const risk = jsCallSummaryPolicy.buildRiskContext(ctx)
    assert.strictEqual(risk.callKind, 'direct')
    assert.strictEqual(risk.resultUse, 'used')
    assert.strictEqual(jsCallSummaryPolicy.getDisabledReason?.(ctx, callNode), undefined)
  })

  it('recognizes direct taint.isTainted on arguments and receivers in jsCallSummaryPolicy', () => {
    const argTaintedRisk = jsCallSummaryPolicy.buildRiskContext({
      scope: { qid: 'app.handler' } as any,
      fclos: { vtype: 'fclos' } as any,
      callInfo: {
        callArgs: {
          args: [{ index: 0, kind: 'positional', value: { taint: { isTainted: true, isTaintedRec: false } } }],
        },
      },
      state: {} as any,
    })
    assert.strictEqual(argTaintedRisk.argEffectShape, 'effectful')

    const receiverTaintedRisk = jsCallSummaryPolicy.buildRiskContext({
      scope: { qid: 'app.handler' } as any,
      fclos: { vtype: 'fclos' } as any,
      callInfo: {
        callArgs: {
          receiver: { _taint: { isTainted: true } },
          args: [],
        },
      },
      state: {} as any,
    })
    assert.strictEqual(receiverTaintedRisk.argEffectShape, 'effectful')
  })

  it('recognizes direct taint.isTainted and ast.node fallback in pythonCallSummaryPolicy', () => {
    const risk = pythonCallSummaryPolicy.buildRiskContext({
      scope: { qid: 'pkg.mod.caller' } as any,
      fclos: {
        vtype: 'fclos',
        qid: 'pkg.mod.callee',
        ast: { node: { type: 'FunctionDefinition' } },
      } as any,
      callInfo: {
        callArgs: {
          args: [{ index: 0, kind: 'positional', value: { taint: { isTainted: true } } }],
        },
      },
      state: { pcond: [] } as any,
    })

    assert.ok(risk.argEffectShape.endsWith('_tainted'), `unexpected argEffectShape: ${risk.argEffectShape}`)
    assert.ok(
      risk.sideEffectRisk.includes('FunctionDefinition_tainted'),
      `unexpected sideEffectRisk: ${risk.sideEffectRisk}`
    )
  })

  it('guards nullish analyzer and malformed replayDelta counters in call-summary adapter', () => {
    const snap = captureCallSummarySideEffectSnapshot(null)
    assert.strictEqual(snap.findings, 0)
    assert.strictEqual(snap.callGraphEdges, 0)
    assert.strictEqual(snap.entrypoints, 0)

    assert.doesNotThrow(() => {
      applyCallSummaryReplayDelta(null)
      applyCallSummaryReplayDelta({ returnMode: 'undefined' } as any)
      applyCallSummaryReplayDelta({
        returnMode: 'undefined',
        counters: { markedSources: Number.NaN, matchedSinks: Number.NaN },
      } as any)
    })

    const ret = buildCallSummaryReplayReturn('scope.q', null)
    assert.ok(ret)
  })
})
