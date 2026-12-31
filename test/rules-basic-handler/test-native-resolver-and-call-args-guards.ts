import assert from 'assert'
import { getExplicitArgCount, getLegacyArgValues } from '../../src/engine/analyzer/common/call-args'

const { processNativeFunction } = require('../../src/engine/analyzer/common/native-resolver')

describe('native-resolver array spread/falsy literal fixes and call-args guards', () => {
  it('spreads elements on native Array.prototype.push instead of pushing the wrapper array', () => {
    const arr: any[] = ['a']
    const fclos = {
      sid: 'push',
      parent: arr,
      ast: { node: Array.prototype.push },
    }
    const newLen = processNativeFunction.call({}, null, fclos, ['b', 'c'], {})
    assert.strictEqual(newLen, 3)
    assert.deepStrictEqual(arr, ['a', 'b', 'c'])
  })

  it('preserves falsy concrete literal return values (false, 0, empty string) and parent qid', () => {
    const strLiteral = { type: 'Literal', value: 'hello', qid: 'scope.str' }
    const startsWithClos = {
      sid: 'startsWith',
      parent: strLiteral,
      ast: { node: String.prototype.startsWith },
    }
    const falseRes = processNativeFunction.call({}, null, startsWithClos, [{ type: 'Literal', value: 'xyz' }], {})
    assert.ok(falseRes, 'expected PrimitiveValue for false result')
    assert.strictEqual(falseRes.value, false)
    assert.strictEqual(falseRes.qid, 'scope.str.false')

    const indexOfClos = {
      sid: 'indexOf',
      parent: strLiteral,
      ast: { node: String.prototype.indexOf },
    }
    const zeroRes = processNativeFunction.call({}, null, indexOfClos, [{ type: 'Literal', value: 'he' }], {})
    assert.ok(zeroRes, 'expected PrimitiveValue for 0 result')
    assert.strictEqual(zeroRes.value, 0)

    const sliceClos = {
      sid: 'slice',
      parent: strLiteral,
      ast: { node: String.prototype.slice },
    }
    const emptyRes = processNativeFunction.call(
      {},
      null,
      sliceClos,
      [
        { type: 'Literal', value: 2 },
        { type: 'Literal', value: 2 },
      ],
      {}
    )
    assert.ok(emptyRes, 'expected PrimitiveValue for empty-string result')
    assert.strictEqual(emptyRes.value, '')
  })

  it('guards nullish fclos, missing _removeMemberValueDirect on __delete__, and short assertEqual args', () => {
    assert.strictEqual(processNativeFunction.call({}, null, null, [], {}), undefined)
    assert.strictEqual(processNativeFunction.call({}, null, { sid: '__delete__', parent: {} }, [], {}), undefined)
    assert.strictEqual(
      processNativeFunction.call(null, null, { sid: '__delete__', parent: {} }, [{}, 'k'], {}),
      undefined
    )
    assert.doesNotThrow(() => {
      processNativeFunction.call({}, null, { sid: 'assertEqual', parent: { sid: '__' } }, [], {})
    })
  })

  it('guards non-array callArgs.args and nullish CallArg entries in call-args helpers', () => {
    const malformed = { callArgs: { args: null as any } }
    assert.deepStrictEqual(getLegacyArgValues(malformed), [])
    assert.strictEqual(getExplicitArgCount(malformed), 0)

    const withHoles = {
      callArgs: {
        args: [
          null as any,
          { index: 0, value: 42, kind: 'positional' as const },
          { index: 1, value: 99, kind: 'spread' as const },
        ],
      },
    }
    assert.deepStrictEqual(getLegacyArgValues(withHoles), [undefined, 42, 99])
    assert.strictEqual(getExplicitArgCount(withHoles), 1)
  })
})
