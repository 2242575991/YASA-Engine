import * as assert from 'assert'
import { describe, it } from 'mocha'
import {
  buildCallbackCallInfo,
  findCallbackApiModel,
  type CallbackApiModel,
} from '../../src/engine/analyzer/common/callback-model'

const { CrossCallVisited, buildCrossCallVisitedKey } = require('../../src/engine/analyzer/common/cross-call-visited')

describe('callback-model tail argument ordering/null guards and CrossCallVisited capacity/key guards', () => {
  const sampleModel: CallbackApiModel = {
    id: 'py.executor.submit',
    language: 'python',
    matcher: {
      method: 'submit',
      receiverIdentities: ['concurrent.futures.ThreadPoolExecutor'],
      minArgs: 1,
    },
    callback: { index: 0 },
    argumentMapping: 'tail',
    receiverPolicy: 'preserve-callback-receiver',
    resultPolicy: 'ignore',
    dispatchPolicy: 'short-circuit-generic-fallback',
  }

  it('sorts out-of-order tail CallArg entries by original index before rebasing to 0..k-1', () => {
    const fnVal: any = { vtype: 'fclos', sid: 'worker' }
    const callInfo: any = {
      callArgs: {
        args: [
          { index: 2, kind: 'positional', value: 'second_tail' },
          { index: 0, kind: 'positional', value: fnVal },
          { index: 1, kind: 'positional', value: 'first_tail' },
        ],
      },
    }

    const built = buildCallbackCallInfo(sampleModel, callInfo)
    assert.ok(built)
    assert.strictEqual(built!.callback, fnVal)
    assert.deepStrictEqual(
      built!.callInfo.callArgs!.args.map((a) => ({ index: a.index, value: a.value })),
      [
        { index: 0, value: 'first_tail' },
        { index: 1, value: 'second_tail' },
      ]
    )
  })

  it('guards nullish callInfo or non-array receiverIdentities in findCallbackApiModel', () => {
    assert.strictEqual(
      findCallbackApiModel(
        { language: 'python', methodName: 'submit', receiverIdentities: null as any, callInfo: {} as any },
        [sampleModel]
      ),
      undefined
    )
    assert.strictEqual(
      findCallbackApiModel(
        {
          language: 'python',
          methodName: 'submit',
          receiverIdentities: ['concurrent.futures.ThreadPoolExecutor'],
          callInfo: null as any,
        },
        [sampleModel]
      ),
      undefined
    )
  })

  it('clamps non-positive or NaN maxEntries in CrossCallVisited so mark() does not self-evict', () => {
    const zeroClamped = new CrossCallVisited(0)
    zeroClamped.mark('k1')
    assert.strictEqual(zeroClamped.size, 1)
    assert.strictEqual(zeroClamped.has('k1'), true)
    zeroClamped.mark('k2')
    assert.strictEqual(zeroClamped.size, 1)
    assert.strictEqual(zeroClamped.has('k2'), true)

    const nanDefault = new CrossCallVisited(Number.NaN)
    nanDefault.mark('a')
    nanDefault.mark('b')
    assert.strictEqual(nanDefault.size, 2)
  })

  it('rejects empty bucketKey and accepts Set or non-array getTags() safely in buildCrossCallVisitedKey', () => {
    const taintMock: any = {
      getTags: () => new Set(['HTTP_INPUT']),
      getTrace: () => [{ file: 'a.py', line: 10, tag: 'SOURCE', affectedNodeName: 'x' }],
    }
    assert.strictEqual(buildCrossCallVisitedKey('', taintMock), null)
    const key = buildCrossCallVisitedKey('symuuid_1', taintMock)
    assert.strictEqual(key, 'symuuid_1#a.py:10:SOURCE:x')

    const brokenTagsTaint: any = {
      getTags: () => null,
      getTrace: () => [],
    }
    assert.strictEqual(buildCrossCallVisitedKey('symuuid_1', brokenTagsTaint), null)
  })
})
