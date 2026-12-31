import * as assert from 'assert'
import { describe, it } from 'mocha'

const HttpServerTaintChecker = require('../../src/checker/taint/python/httpserver-taint-checker')

function makeDoMethod(name: string, filePath: string, line: number): any {
  const fdef = {
    type: 'FunctionDefinition',
    id: { type: 'Identifier', name },
    parameters: [
      {
        type: 'VariableDeclaration',
        id: { type: 'Identifier', name: 'self' },
        loc: {
          sourcefile: filePath,
          start: { line, column: 9 },
          end: { line, column: 13 },
        },
      },
    ],
    loc: {
      sourcefile: filePath,
      start: { line, column: 5 },
      end: { line: line + 8, column: 5 },
    },
  }
  return {
    vtype: 'fclos',
    sid: name,
    ast: { node: fdef, fdef },
  }
}

function makeHttpHandlerClass(className: string, methods: Record<string, any>): any {
  const cdef = {
    type: 'ClassDefinition',
    id: { type: 'Identifier', name: className },
    supers: [{ type: 'Identifier', name: 'BaseHTTPRequestHandler' }],
  }
  return {
    vtype: 'class',
    sid: className,
    ast: { node: cdef, cdef },
    value: methods,
  }
}

describe('HttpServerTaintChecker union handler classes, subclass overrides, and null guards', () => {
  it('survives nullish info and info.res in triggerAtFunctionCallAfter and triggerAtMemberAccess', () => {
    const checker = new HttpServerTaintChecker({})
    assert.doesNotThrow(() => {
      checker.triggerAtFunctionCallAfter({}, {}, null, {}, null)
      checker.triggerAtMemberAccess(
        {},
        {},
        {
          type: 'MemberAccess',
          object: { type: 'Identifier', name: 'self' },
          property: { type: 'Identifier', name: 'path' },
        },
        {},
        {}
      )
    })
  })

  it('unwraps UnionValue HTTP handler classes in HTTPServer arguments and prefers <localDef_do_*> subclass overrides', () => {
    const checker = new HttpServerTaintChecker({})
    const baseDoPost = makeDoMethod('do_POST', '/repo/server/base_handler.py', 10)
    const childDoPost = makeDoMethod('do_POST', '/repo/server/prod_handler.py', 40)
    const devDoGet = makeDoMethod('do_GET', '/repo/server/dev_handler.py', 15)

    const prodCls = makeHttpHandlerClass('ProdAPIHandler', {
      do_POST: baseDoPost,
      '<localDef_do_POST>': childDoPost,
    })
    const devCls = makeHttpHandlerClass('DevAPIHandler', {
      do_GET: devDoGet,
    })

    const unionCls: any = { vtype: 'union', value: [{ vtype: 'undefine' }, prodCls, devCls] }
    unionCls.value.push(unionCls) // cycle guard

    const analyzer: any = {}
    checker.triggerAtFunctionCallAfter(
      analyzer,
      {},
      { type: 'CallExpression', callee: { type: 'Identifier', name: 'HTTPServer' } },
      {},
      {
        fclos: { sid: 'HTTPServer' },
        ret: null,
        callInfo: {
          callArgs: {
            args: [
              { index: 0, value: { vtype: 'object' } },
              { index: 1, value: unionCls },
            ],
          },
        },
      }
    )

    assert.strictEqual(Array.isArray(analyzer.entryPoints), true)
    assert.strictEqual(analyzer.entryPoints.length, 2)
    const prodEp = analyzer.entryPoints.find((e: any) => e.funcReceiverType === 'ProdAPIHandler')
    assert.ok(prodEp)
    assert.ok(String(prodEp.filePath).includes('prod_handler.py'))

    const prodSelfSource = checker.sourceScope.value.find((s: any) => s.locStart === 40)
    assert.ok(prodSelfSource, 'Expected <localDef_do_POST> override line 40 to be marked rather than base line 10')
  })
})
