import assert from 'assert'
import os from 'os'
import { GoExternalReturnModelResolver } from '../../src/engine/analyzer/golang/common/go-external-return-model'

describe('GoExternalReturnModelResolver pointer-receiver normalization and resource fallback', () => {
  const customModels = {
    'net/http.Client.Do': {
      returnTypes: [{ type: 'PointerType', element: { type: 'Identifier', name: 'http.Response' } }],
      packageAliases: ['http.Client'],
      importPaths: ['net/http.Client'],
      calleeNames: ['Do'],
      canonicalCallee: 'net/http.Client.Do',
    },
  }

  it('matches pointer-receiver Go method QIDs such as (*net/http.Client).Do and net/http.(*Client).Do', () => {
    const resolver = new GoExternalReturnModelResolver(customModels)
    const fromParenPtr = resolver.findForFclos({ qid: '(*net/http.Client).Do' } as any)
    assert.ok(fromParenPtr)
    assert.strictEqual(fromParenPtr!.canonicalCallee, 'net/http.Client.Do')

    const fromPkgParenPtr = resolver.findForFclos({ qid: 'net/http.(*Client).Do' } as any)
    assert.ok(fromPkgParenPtr)
    assert.strictEqual(fromPkgParenPtr!.canonicalCallee, 'net/http.Client.Do')

    const fromLeadingStar = resolver.findForFclos({
      property: { name: 'Do' },
      object: { qid: '*http.Client' },
    } as any)
    assert.ok(fromLeadingStar)
    assert.strictEqual(fromLeadingStar!.canonicalCallee, 'net/http.Client.Do')
  })

  it('loads built-in external-return-models.json via package-relative fallback even when CWD is os.tmpdir()', () => {
    const prevCwd = process.cwd()
    try {
      process.chdir(os.tmpdir())
      const resolver = new GoExternalReturnModelResolver()
      assert.doesNotThrow(() => resolver.findForFclos({ qid: 'net/http.Get' } as any))
    } finally {
      process.chdir(prevCwd)
    }
  })

  it('guards nullish CallExpression nodes in findForCallNode and formatCallQid', () => {
    const resolver = new GoExternalReturnModelResolver(customModels)
    assert.strictEqual(resolver.findForCallNode(null), null)
    assert.strictEqual(resolver.findForCallNode(undefined), null)
    assert.strictEqual(resolver.formatCallQid(null), '')
  })

  it('formats canonical call QID when CallExpression callee carries pointer-receiver qid', () => {
    const resolver = new GoExternalReturnModelResolver(customModels)
    const callNode: any = {
      type: 'CallExpression',
      callee: {
        type: 'MemberAccess',
        qid: '(*net/http.Client).Do',
        object: { type: 'Identifier', name: 'client' },
        property: { type: 'Identifier', name: 'Do' },
      },
      arguments: [{ type: 'Identifier', name: 'req' }],
    }
    const model = resolver.findForCallNode(callNode)
    assert.ok(model)
    assert.strictEqual(resolver.formatCallQid(callNode, model!), 'net/http.Client.Do(req)')
  })
})
