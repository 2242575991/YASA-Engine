import * as assert from 'assert'
import { describe, it } from 'mocha'

const TornadoTaintChecker = require('../../src/checker/taint/python/tornado-taint-checker')
const { isTornadoCall } = require('../../src/checker/taint/python/tornado-util')

function makeTornadoMethod(name: string, filePath: string, params: string[], line = 10): any {
  const parameters = params.map((p, idx) => ({
    type: 'VariableDeclaration',
    id: { type: 'Identifier', name: p },
    loc: {
      sourcefile: filePath,
      start: { line: line + idx, column: 1 },
      end: { line: line + idx, column: 10 },
    },
  }))
  const fdef = {
    type: 'FunctionDefinition',
    id: { type: 'Identifier', name },
    parameters,
    loc: {
      sourcefile: filePath,
      start: { line, column: 1 },
      end: { line: line + 8, column: 1 },
    },
  }
  return {
    vtype: 'fclos',
    sid: name,
    ast: { node: fdef, fdef },
  }
}

describe('TornadoTaintChecker cycle guards, union handlers, and subclass overrides', () => {
  it('guards isTornadoCall against null callee and cyclic object chains', () => {
    assert.strictEqual(isTornadoCall({ type: 'CallExpression', callee: null }, 'Application'), false)

    const cycObj: any = { name: 'wrapper' }
    cycObj.object = cycObj
    assert.strictEqual(
      isTornadoCall(
        {
          type: 'CallExpression',
          callee: { type: 'MemberAccess', object: cycObj, property: { name: '__init__' } },
        },
        'Application'
      ),
      false
    )
  })

  it('registers all branches of union route handlers (including after undefine) and terminates on cycles', () => {
    const checker = new TornadoTaintChecker({})
    const h1 = {
      vtype: 'class',
      sid: 'OrderV1Handler',
      value: { get: makeTornadoMethod('get', '/repo/app/v1.py', ['self', 'order_id'], 10) },
    }
    const h2 = {
      vtype: 'class',
      sid: 'OrderV2Handler',
      value: { post: makeTornadoMethod('post', '/repo/app/v2.py', ['self', 'order_id'], 30) },
    }

    const unionHandler: any = {
      vtype: 'union',
      value: [{ vtype: 'undefine' }, h1, h2],
    }
    unionHandler.value.push(unionHandler) // self-cycle

    const routes = {
      vtype: 'object',
      value: [
        {
          vtype: 'object',
          value: {
            '0': { value: '/orders/(.*)' },
            '1': unionHandler,
          },
        },
      ],
    }

    const analyzer: any = {}
    const appCallNode = {
      type: 'CallExpression',
      callee: { type: 'Identifier', name: 'Application' },
    }

    assert.doesNotThrow(() => {
      checker.triggerAtFunctionCallBefore(
        analyzer,
        {},
        appCallNode,
        {},
        {
          fclos: { qid: 'tornado.web.Application' },
          callInfo: { callArgs: { args: [{ index: 0, value: routes }] } },
        }
      )
    })

    assert.strictEqual(Array.isArray(analyzer.entryPoints), true)
    assert.strictEqual(analyzer.entryPoints.length, 2)
    assert.deepStrictEqual(analyzer.entryPoints.map((e: any) => `${e.funcReceiverType}.${e.functionName}`).sort(), [
      'OrderV1Handler.get',
      'OrderV2Handler.post',
    ])
  })

  it('prefers <localDef_*> subclass overrides, supports head/options, and preserves buildClassSymbol parameters', () => {
    const checker = new TornadoTaintChecker({})
    const baseGet = makeTornadoMethod('get', '/repo/app/base.py', ['self'], 5)
    const childGet = makeTornadoMethod('get', '/repo/app/child.py', ['self', 'slug'], 20)
    const headMethod = makeTornadoMethod('head', '/repo/app/child.py', ['self', 'probe_id'], 40)

    const subclassSym = {
      vtype: 'class',
      sid: 'ChildHandler',
      value: {
        get: baseGet,
        '<localDef_get>': childGet,
        head: headMethod,
      },
    }

    const fallbackClassAst = {
      type: 'ClassDefinition',
      id: { name: 'AstFallbackHandler' },
      body: [
        {
          type: 'FunctionDefinition',
          id: { name: 'options' },
          parameters: [
            { type: 'VariableDeclaration', id: { name: 'self' } },
            {
              type: 'VariableDeclaration',
              id: { name: 'tenant_id' },
              loc: { sourcefile: '/repo/app/fallback.py', start: { line: 61 }, end: { line: 61 } },
            },
            { type: 'VariableDeclaration', id: null },
          ],
          loc: { sourcefile: '/repo/app/fallback.py', start: { line: 60 }, end: { line: 65 } },
        },
      ],
    }

    const routes = {
      vtype: 'object',
      value: [
        { vtype: 'object', value: { '0': { value: '/child/(.*)' }, '1': subclassSym } },
        { vtype: 'object', value: { '0': { value: '/fallback/(.*)' }, '1': { ast: { node: fallbackClassAst } } } },
      ],
    }

    const analyzer: any = {
      processInstruction: () => null, // exercise buildClassSymbol fallback
    }
    checker.triggerAtFunctionCallBefore(
      analyzer,
      {},
      { type: 'CallExpression', callee: { type: 'Identifier', name: 'Application' } },
      {},
      {
        fclos: { qid: 'tornado.web.Application' },
        callInfo: { callArgs: { args: [{ index: 0, value: routes }] } },
      }
    )

    assert.strictEqual(analyzer.entryPoints.length, 3)
    const markedPaths = checker.sourceScope.value.map((s: any) => s.path).sort()
    assert.deepStrictEqual(markedPaths, ['probe_id', 'slug', 'tenant_id'])

    // Null info/argvalues guards on triggerAtMemberAccess & triggerAtFunctionCallAfter
    assert.doesNotThrow(() => {
      checker.triggerAtMemberAccess(analyzer, {}, { type: 'MemberAccess' }, {}, {})
      checker.triggerAtFunctionCallAfter(
        analyzer,
        {},
        { type: 'CallExpression', callee: { name: 'loads' } },
        {},
        { fclos: {}, ret: {} }
      )
    })
  })
})
