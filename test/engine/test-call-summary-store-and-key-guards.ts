import * as assert from 'assert'
import { describe, it } from 'mocha'
import { CallSummaryLayeredStore } from '../../src/engine/analyzer/common/call-summary/store'
import {
  buildCallSummaryPcondKey,
  buildCallSummaryRuntimeStateKey,
  buildCallSummaryTargetKey,
  hasCallSummaryOptionalRuntimeState,
} from '../../src/engine/analyzer/common/call-summary/keys'

describe('CallSummaryLayeredStore observeShape initial-slot insertion and call-summary key guards', () => {
  it('registers shapeKey when observeShapeLayer is invoked on an unseen targetKey so observeRiskLayer succeeds', () => {
    const store = new CallSummaryLayeredStore()
    const targetKey = buildCallSummaryTargetKey({ callerQid: 'app.caller', callee: { qid: 'app.callee' } as any })
    const args = [{ node: { type: 'Identifier' } }]

    const shapeRes = store.observeShapeLayer(targetKey, args)
    assert.strictEqual(shapeRes.hit, false)
    assert.ok(shapeRes.shapeKey)
    assert.strictEqual(store.hasShapeLayer(targetKey), true)
    assert.strictEqual(store.hasRiskLayer(targetKey, shapeRes.shapeKey!), true)

    const riskRes1 = store.observeRiskLayer(targetKey, shapeRes.shapeKey!, 'direct')
    const riskRes2 = store.observeRiskLayer(targetKey, shapeRes.shapeKey!, 'direct')
    assert.strictEqual(riskRes1.hit, false)
    assert.strictEqual(riskRes2.hit, true)
    assert.strictEqual(store.getStats().l3Keys, 1)
  })

  it('materializes missing L1/L2 maps when observeRiskLayer is invoked directly', () => {
    const store = new CallSummaryLayeredStore()
    const targetKey = buildCallSummaryTargetKey({ callerQid: 'mod.f1', callee: { qid: 'mod.f2' } as any })
    const shapeKey = { key: '1|Literal', rawBytes: 9, storedBytes: 9 }

    const res = store.observeRiskLayer(targetKey, shapeKey, 'member')
    assert.strictEqual(res.hit, false)
    assert.strictEqual(store.hasRiskLayer(targetKey, shapeKey), true)
    assert.strictEqual(store.getStats().l1Keys, 1)
    assert.strictEqual(store.getStats().l2Keys, 1)
    assert.strictEqual(store.getStats().l3Keys, 1)
  })

  it('guards nullish pcond items in buildCallSummaryPcondKey without throwing', () => {
    const pcondWithNulls: any = [null, undefined, { type: 'BinaryExpression', loc: { start: { line: 15, column: 4 } } }]
    const key = buildCallSummaryPcondKey(pcondWithNulls)
    assert.ok(key.key.length > 0 && key.key !== '0')
  })

  it('recognizes taint.isTainted consistently with taint.isTaintedRec and measures UTF-8 byte lengths', () => {
    const argWithIsTainted = [{ value: { taint: { isTainted: true } } }]
    assert.strictEqual(hasCallSummaryOptionalRuntimeState(argWithIsTainted, undefined, undefined), true)

    const rtKey = buildCallSummaryRuntimeStateKey(argWithIsTainted, { _taint: { isTainted: true } }, undefined)
    assert.ok(rtKey.key.startsWith('1|1|') || rtKey.key.startsWith('sha256:'))

    // Multi-byte UTF-8 QID exceeding 64 UTF-8 bytes (< 64 UTF-16 code units) must hash to sha256:
    const unicodeQid = '模块_控制器_服务_处理器_入口_验证_安全_审计_参数' // 28 chars = 76 UTF-8 bytes
    const unicodeTarget = buildCallSummaryTargetKey({ callerQid: unicodeQid, callee: { qid: 'fn' } as any })
    assert.ok(unicodeTarget.rawBytes > 64)
    assert.ok(unicodeTarget.key.startsWith('sha256:'))
  })
})
