import assert from 'assert'

const {
  valueUtil: {
    ValueUtil: { ObjectValue, PrimitiveValue },
  },
} = require('../../src/engine/analyzer/common')
const { processPromise } = require('../../src/engine/analyzer/javascript/common/builtins/promise')
const {
  processReflectDelete,
  processReflectGet,
  processReflectSet,
} = require('../../src/engine/analyzer/javascript/common/builtins/reflect-builtins')

describe('JavaScript Promise.then onRejected and Reflect builtin key/target guards', () => {
  it('invokes the 2nd onRejected callback in Promise.prototype.then with stored rejection payload', () => {
    const promiseObj = new ObjectValue('scope', { sid: 'Promise<instance_1>', qid: 'scope.Promise<instance_1>' })
    const calls: Array<{ fn: any; args: any[] }> = []
    const mockAnalyzer = {
      buildCallArgs(_node: any, args: any[]) {
        return { args }
      },
      executeCall(_node: any, fn: any, _state: any, _scope: any, info: any) {
        if (typeof fn?.runtime?.execute === 'function') {
          return fn.runtime.execute.call(mockAnalyzer, fn, info.callArgs.args, {}, {}, {})
        }
        calls.push({ fn, args: info.callArgs.args })
        return undefined
      },
    }

    const rejectedPayload = new PrimitiveValue('scope', 'errPayload', 'tainted_err', 'string')
    const executor = {
      runtime: {
        execute(_fclos: any, execArgs: any[]) {
          const rejectFn = execArgs[1]
          rejectFn.runtime.execute(rejectFn, [rejectedPayload], {}, {}, {})
        },
      },
    }

    processPromise.call(mockAnalyzer, promiseObj, [executor], {}, {}, {})
    const thenFn = promiseObj.getFieldValue('then')
    const onFulfilled = { name: 'onFulfilled' }
    const onRejected = { name: 'onRejected' }
    thenFn.runtime.execute.call(mockAnalyzer, { parent: promiseObj }, [onFulfilled, onRejected], {}, {}, {})

    assert.strictEqual(calls.length, 2)
    assert.strictEqual(calls[0].fn, onFulfilled)
    assert.strictEqual(calls[1].fn, onRejected)
    assert.strictEqual(calls[1].args[0], rejectedPayload)
  })

  it('guards zero-argument resolve()/reject() and non-string promise.sid without throwing', () => {
    const promiseObj = new ObjectValue('scope', { sid: 'Promise', qid: 'scope.Promise' })
    const mockAnalyzer = {
      buildCallArgs(_node: any, args: any[]) {
        return { args }
      },
      executeCall(_node: any, fn: any, _state: any, _scope: any, info: any) {
        if (typeof fn?.runtime?.execute === 'function') {
          return fn.runtime.execute.call(mockAnalyzer, fn, info.callArgs.args, {}, {}, {})
        }
      },
    }
    const zeroArgExecutor = {
      runtime: {
        execute(_fclos: any, execArgs: any[]) {
          execArgs[0].runtime.execute(execArgs[0], [], {}, {}, {})
          execArgs[1].runtime.execute(execArgs[1], null, {}, {}, {})
        },
      },
    }
    assert.doesNotThrow(() => {
      processPromise.call(mockAnalyzer, promiseObj, [zeroArgExecutor], {}, {}, {})
      const thenFn = promiseObj.getFieldValue('then')
      thenFn.runtime.execute.call(mockAnalyzer, { parent: { sid: 123 } }, [{}], {}, {}, {})
    })
    assert.strictEqual(promiseObj.getMisc('promise').resolve.vtype, 'undefine')
    assert.strictEqual(promiseObj.getMisc('promise').reject.vtype, 'undefine')
  })

  it('resolves PrimitiveValue.value property keys across Reflect.set, Reflect.get, and Reflect.deleteProperty', () => {
    const target = new ObjectValue('scope', { sid: 'obj', qid: 'scope.obj' })
    const propKey = new PrimitiveValue('scope', '"secretKey"', 'secretKey', 'string')
    const val = new PrimitiveValue('scope', '"taintedVal"', 'taintedVal', 'string')

    processReflectSet(null, [target, propKey, val], {}, { loc: null }, {})
    const fetched = processReflectGet(null, [target, propKey], {}, {}, {})
    assert.ok(fetched, 'expected Reflect.get to find property set via PrimitiveValue.value key')

    processReflectDelete(null, [target, propKey], {}, {}, {})
    const afterDelete = processReflectGet(null, [target, propKey], {}, {}, {})
    assert.ok(!afterDelete || afterDelete.vtype === 'undefine')
  })

  it('guards nullish targets, nullish property keys, and missing node.loc in Reflect builtins', () => {
    assert.doesNotThrow(() => {
      assert.strictEqual(processReflectGet(null, [null, null], {}, null, {}), undefined)
      assert.strictEqual(processReflectSet(null, [null, null, 1], {}, null, {}), null)
      processReflectDelete(null, [null, null], {}, null, {})
    })
  })
})
