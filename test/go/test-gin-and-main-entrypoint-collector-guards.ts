import * as assert from 'assert'
import { beforeEach, describe, it } from 'mocha'

const {
  getGinEntryPointAndSource,
  collectRouteRegistry,
  clearProcessedRouteRegistry,
  getGinDefaultEntrypoint,
} = require('../../src/engine/analyzer/golang/gin/entrypoint-collector/gin-default-entrypoint')
const {
  getMainEntryPoints,
} = require('../../src/engine/analyzer/golang/common/entrypoint-collector/go-default-entrypoint')

describe('Gin and Go main entrypoint collector route verb, union handler, and cycle guards', () => {
  beforeEach(() => {
    clearProcessedRouteRegistry()
  })

  it('eliminates duplicate BindQuery taint source rules in getGinEntryPointAndSource', () => {
    const { TaintSource } = getGinEntryPointAndSource({})
    const bindQueryRules = TaintSource.filter((r: any) => r.path === 'BindQuery')
    assert.strictEqual(bindQueryRules.length, 1)
  })

  it('collects PATCH/HEAD/OPTIONS/Any Gin routes and expands union handler arrays without cyclic scope hangs', () => {
    const handlerA = {
      vtype: 'fclos',
      sid: 'patchUserV1',
      ast: { node: { loc: { sourcefile: 'api/user.go', start: { line: 10 } } } },
    }
    const handlerB = {
      vtype: 'fclos',
      sid: 'patchUserV2',
      ast: { node: { loc: { sourcefile: 'api/user.go', start: { line: 28 } } } },
    }

    const cyclicScopeA: any = { _field: {} }
    const cyclicScopeB: any = { _field: { realHandler: handlerA }, parent: cyclicScopeA }
    cyclicScopeA.parent = cyclicScopeB

    const patchCallNode = {
      type: 'CallExpression',
      loc: { sourcefile: 'router.go', start: { line: 40 } },
      callee: { type: 'MemberAccess', property: { name: 'PATCH' } },
      arguments: [
        { type: 'Literal', value: '/users/:id' },
        { type: 'Identifier', name: 'h' },
      ],
    }
    const registrar = { rtype: '*gin.RouterGroup' }

    const collected = collectRouteRegistry(
      patchCallNode,
      registrar,
      [{ vtype: 'primitive' }, [handlerA, handlerB]],
      cyclicScopeA
    )
    assert.ok(Array.isArray(collected))
    assert.strictEqual(collected.length, 2)

    const anyCallNode = {
      type: 'CallExpression',
      loc: { sourcefile: 'router.go', start: { line: 44 } },
      callee: { type: 'MemberAccess', property: { name: 'Any' } },
      arguments: [
        { type: 'Literal', value: '/hook' },
        {
          type: 'CallExpression',
          callee: { type: 'Identifier', name: 'Wrap' },
          arguments: [{ type: 'Identifier', name: 'realHandler' }],
        },
      ],
    }
    const wrapped = collectRouteRegistry(anyCallNode, registrar, [{ vtype: 'primitive' }, handlerB], cyclicScopeA)
    assert.strictEqual(wrapped.length, 1)
    assert.strictEqual(wrapped[0], handlerA)
  })

  it('deduplicates Go main and Gin default entrypoints and tolerates nullish packageManager inputs', () => {
    assert.deepStrictEqual(getMainEntryPoints(null), [])
    assert.deepStrictEqual(getGinDefaultEntrypoint(undefined), [])

    const sharedMainAst = { type: 'FunctionDefinition', id: { name: 'main' } }
    const main1 = { vtype: 'fclos', ast: { node: sharedMainAst, fdef: sharedMainAst } }
    const main2 = { vtype: 'fclos', ast: { node: sharedMainAst, fdef: sharedMainAst } }
    const pkg = { _field: { a: main1, b: main2 } }

    const mains = getMainEntryPoints(pkg)
    assert.strictEqual(mains.length, 1)
  })
})
