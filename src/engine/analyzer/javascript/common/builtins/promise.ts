const {
  valueUtil: {
    ValueUtil: { FunctionValue, UndefinedValue },
  },
} = require('../../../common')

function isPromiseInstance(promise: any): boolean {
  return Boolean(
    promise &&
    typeof promise.sid === 'string' &&
    (promise.sid === 'Promise' || promise.sid.includes('Promise<instance'))
  )
}

/**
 *
 * @param fclos
 * @param argvalues
 * @param state
 * @param node
 * @param scope
 */
function processThen(this: any, fclos: any, argvalues: any[], state: any, node: any, scope: any): any {
  const handleFulfilled = Array.isArray(argvalues) ? argvalues[0] : undefined
  const handleRejected = Array.isArray(argvalues) ? argvalues[1] : undefined
  const promise = fclos?.parent ?? fclos?._this
  if (isPromiseInstance(promise)) {
    if (handleFulfilled) {
      let resolve = promise.getMisc?.('promise')?.resolve
      if (!resolve) {
        resolve = new UndefinedValue()
      }
      const thenRes = (this as any).executeCall(node, handleFulfilled, state, scope, {
        callArgs: (this as any).buildCallArgs(node, [resolve], handleFulfilled),
      })
      if (thenRes && promise.getMisc?.('promise')) {
        promise.getMisc('promise').resolve = thenRes
      }
    }
    if (handleRejected) {
      let reject = promise.getMisc?.('promise')?.reject
      if (!reject) {
        reject = new UndefinedValue()
      }
      const rejectRes = (this as any).executeCall(node, handleRejected, state, scope, {
        callArgs: (this as any).buildCallArgs(node, [reject], handleRejected),
      })
      if (rejectRes && promise.getMisc?.('promise') && !handleFulfilled) {
        promise.getMisc('promise').resolve = rejectRes
      }
    }
  }
  return promise
}

/**
 *
 * @param fclos
 * @param argvalues
 * @param state
 * @param node
 * @param scope
 */
function processCatch(this: any, fclos: any, argvalues: any[], state: any, node: any, scope: any): any {
  const handleRejected = Array.isArray(argvalues) ? argvalues[0] : undefined
  const promise = fclos?.parent ?? fclos?._this
  if (handleRejected && isPromiseInstance(promise)) {
    // 存到reject的参数
    let reject = promise.getMisc?.('promise')?.reject
    if (!reject) {
      reject = new UndefinedValue()
    }
    // 把catch的参数值当成 fclos 参数error替换成reject接受的参数信息
    ;(this as any).executeCall(node, handleRejected, state, scope, {
      callArgs: (this as any).buildCallArgs(node, [reject], handleRejected),
    })
  }
  return promise
}

module.exports = {
  processPromise(promise: any, argvalues: any[], state: any, node: any, scope: any): void {
    if (!promise || typeof promise.setFieldValue !== 'function') return
    /**
     *
     * @param val
     * @param name
     */
    function _process(val: any, name: string): void {
      let promiseMisc = promise.getMisc('promise')
      if (!promiseMisc) {
        promiseMisc = {}
        promise.setMisc('promise', promiseMisc)
      }
      promiseMisc[name] = val
    }

    // 将resolve/reject的参数的符号值argvalue存到当前promise的misc中
    /**
     *
     * @param fclos
     * @param argvalues
     * @param state
     * @param node
     * @param scope
     */
    function processReject(fclos: any, argvalues: any[], state: any, node: any, scope: any): void {
      const rejectedVal = Array.isArray(argvalues) && argvalues.length > 0 ? argvalues[0] : new UndefinedValue()
      _process(rejectedVal, 'reject')
    }

    /**
     *
     * @param fclos
     * @param argvalues
     * @param state
     * @param node
     * @param scope
     */
    function processResolve(fclos: any, argvalues: any[], state: any, node: any, scope: any): void {
      const resolvedVal = Array.isArray(argvalues) && argvalues.length > 0 ? argvalues[0] : new UndefinedValue()
      _process(resolvedVal, 'resolve')
    }

    const executorArgs = [
      new FunctionValue('', {
        sid: 'resolve',
        qid: 'promise.resolve',
        parent: null,
        runtime: { execute: processResolve },
      }),
      new FunctionValue('', {
        sid: 'reject',
        qid: 'promise.reject',
        parent: null,
        runtime: { execute: processReject },
      }),
    ]

    promise.setFieldValue(
      'then',
      new FunctionValue('', {
        sid: 'then',
        qid: 'promise.then',
        runtime: { execute: processThen },
        parent: promise,
      })
    )

    // 创建promise的时候 要对该promise对象进行建模
    // 新增对catch的建模以后就能执行到catch的处理
    promise.setFieldValue(
      'catch',
      new FunctionValue('', {
        sid: 'catch',
        qid: 'promise.catch',
        runtime: { execute: processCatch },
        parent: promise,
      })
    )

    const executor = argvalues && argvalues[0]
    if (executor) {
      this.executeCall(node, executor, state, scope, { callArgs: this.buildCallArgs(node, executorArgs, executor) })
    }
  },
}
