import assert from 'assert'
import {
  GO_CONTEXT_KEY_FIELD,
  GO_CONTEXT_PARENT_FIELD,
  GO_CONTEXT_VALUE_FIELD,
  isSameGoContextKey,
  processGoContextBuiltinCall,
  resolveGoContextValue,
  setGoContextMember,
} from '../../src/engine/analyzer/golang/common/builtins/go-context-builtins'
import { processCobraContextCall } from '../../src/engine/analyzer/golang/cobra/cobra-context-model'

describe('go-context-builtins primitive-key collision/cycle guards and cobra-context-model host guards', () => {
  it('does not collide distinct string or int literal keys that share built-in Go rtype', () => {
    const userKey: any = { vtype: 'primitive', type: 'Literal', value: 'userID', rtype: 'string', sid: '"userID"' }
    const roleKey: any = { vtype: 'primitive', type: 'Literal', value: 'role', rtype: 'string', sid: '"role"' }
    const userKeyCopy: any = { vtype: 'primitive', type: 'Literal', value: 'userID', rtype: 'string', sid: '"userID"' }

    assert.strictEqual(isSameGoContextKey(userKey, roleKey), false)
    assert.strictEqual(isSameGoContextKey(userKey, userKeyCopy), true)

    const symStringA: any = { vtype: 'symbol', qid: 'pkg.KeyUser', rtype: 'string' }
    const symStringB: any = { vtype: 'symbol', qid: 'pkg.KeyRole', rtype: 'string' }
    assert.strictEqual(isSameGoContextKey(symStringA, symStringB), false)
  })

  it('preserves custom named struct key matching in Go context.WithValue / Value', () => {
    const structKeyWrite: any = { vtype: 'object', qid: 'auth.ctxKey<instance_1>', rtype: 'auth.ctxKey' }
    const structKeyRead: any = { vtype: 'object', qid: 'auth.ctxKey<instance_2>', rtype: 'auth.ctxKey' }
    assert.strictEqual(isSameGoContextKey(structKeyWrite, structKeyRead), true)
  })

  it('traverses intermediate wrapper contexts without GO_CONTEXT_VALUE_FIELD and terminates on parent cycles', () => {
    const key: any = { vtype: 'primitive', value: 'traceId', rtype: 'string' }
    const payload: any = { vtype: 'primitive', value: 'tainted-123' }
    const rootCtx: any = { vtype: 'object', misc_: {} }
    setGoContextMember(rootCtx, GO_CONTEXT_KEY_FIELD, key)
    setGoContextMember(rootCtx, GO_CONTEXT_VALUE_FIELD, payload)

    const cancelWrapper: any = { vtype: 'object', misc_: {} }
    setGoContextMember(cancelWrapper, GO_CONTEXT_PARENT_FIELD, rootCtx)

    const resolvedViaBuiltin = processGoContextBuiltinCall({
      analyzer: { processInstruction: () => cancelWrapper } as any,
      scope: { qid: 'main' } as any,
      node: { type: 'CallExpression' } as any,
      state: {} as any,
      fclos: null,
      methodName: 'Value',
      receiver: cancelWrapper,
      argvalues: [key],
    })
    assert.strictEqual(resolvedViaBuiltin, payload)

    const cycA: any = { vtype: 'object', misc_: {} }
    const cycB: any = { vtype: 'object', misc_: {} }
    setGoContextMember(cycA, GO_CONTEXT_PARENT_FIELD, cycB)
    setGoContextMember(cycB, GO_CONTEXT_PARENT_FIELD, cycA)
    const cycRes = resolveGoContextValue(cycA, key)
    assert.strictEqual(cycRes.vtype, 'undefine')
  })

  it('guards non-object analyzer hosts in processCobraContextCall without WeakMap TypeError', () => {
    const cmdReceiver: any = { vtype: 'object', qid: 'cmd', rtype: '*cobra.Command', misc_: {} }
    const ctxVal: any = { vtype: 'object', sid: 'ctx' }

    assert.doesNotThrow(() => {
      processCobraContextCall({
        analyzer: null as any,
        scope: {} as any,
        node: {} as any,
        state: {} as any,
        fclos: null,
        methodName: 'SetContext',
        receiver: cmdReceiver,
        argvalues: [ctxVal],
      })
    })

    const fetched = processCobraContextCall({
      analyzer: undefined as any,
      scope: {} as any,
      node: {} as any,
      state: {} as any,
      fclos: null,
      methodName: 'Context',
      receiver: cmdReceiver,
      argvalues: [],
    })
    assert.strictEqual(fetched, ctxVal)
  })
})
