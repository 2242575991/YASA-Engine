import * as assert from 'assert'
import { describe, it } from 'mocha'

const DjangoTaintChecker = require('../../src/checker/taint/python/django-taint-checker')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const Unit = require('../../src/engine/analyzer/common/value/unit')

function makeViewFclos(name: string, sourcefile: string, paramNames: Array<string | null>, withLocations = true): any {
  const parameters = paramNames.map((pName, idx) => ({
    type: 'VariableDeclaration',
    id: pName ? { type: 'Identifier', name: pName } : null,
    _meta: pName === 'kwargs' ? { varkw: true } : {},
    loc: withLocations
      ? {
          sourcefile,
          start: { line: 10 + idx, column: 1 },
          end: { line: 10 + idx, column: 12 },
        }
      : undefined,
  }))
  const fdef = {
    type: 'FunctionDefinition',
    id: { type: 'Identifier', name },
    parameters,
    loc: {
      sourcefile,
      start: { line: 10, column: 1 },
      end: { line: 25, column: 1 },
    },
  }
  return {
    vtype: 'fclos',
    sid: name,
    qid: `<app>.views.${name}`,
    ast: { node: fdef, fdef },
  }
}

describe('DjangoTaintChecker cross-platform Windows path support and AST null guards', () => {
  it('registers Windows backslash urls.py and survives PEP 526 null-init VariableDeclaration', () => {
    const checker = new DjangoTaintChecker({})
    const winUrlsPath = 'C:\\repo\\myproject\\urls.py'
    const compileUnit = {
      type: 'CompileUnit',
      loc: { sourcefile: winUrlsPath },
      body: [
        // PEP 526 annotated declaration without initializer: `app_name: str` -> init === null
        {
          type: 'VariableDeclaration',
          id: { type: 'Identifier', name: 'app_name' },
          init: null,
        },
        {
          type: 'VariableDeclaration',
          id: { type: 'Identifier', name: 'path' },
          init: {
            type: 'ImportExpression',
            from: { type: 'Literal', value: 'django.urls' },
            imported: { type: 'Identifier', name: 'path' },
          },
        },
      ],
    }

    assert.doesNotThrow(() => {
      checker.triggerAtCompileUnit({}, {}, compileUnit, {}, {})
    })

    const detailView = makeViewFclos(
      'repo_detail',
      'C:\\repo\\myproject\\views.py',
      ['request', 'org_id', 'repo_id', null],
      false
    )
    const analyzer: any = {
      processInstruction: () => detailView,
    }

    // Destructuring / member assignment without `left.name` must not throw
    assert.doesNotThrow(() => {
      checker.triggerAtAssignment(
        analyzer,
        {},
        {
          type: 'AssignmentExpression',
          loc: { sourcefile: 'c:/repo/myproject/urls.py' },
          left: { type: 'TupleExpression', elements: [] },
          right: {},
        },
        {},
        {}
      )
    })

    // urlpatterns assignment with mixed drive case + multi-parameter route `<int:org_id>/<slug:repo_id>/`
    const urlAssignment = {
      type: 'AssignmentExpression',
      loc: { sourcefile: 'c:\\repo\\myproject\\urls.py' },
      left: { type: 'Identifier', name: 'urlpatterns' },
      right: {
        type: 'ObjectExpression',
        properties: [
          {
            value: {
              type: 'CallExpression',
              callee: { type: 'Identifier', name: 'path' },
              arguments: [
                { type: 'Literal', value: 'orgs/<int:org_id>/repos/<slug:repo_id>/' },
                { type: 'Identifier', name: 'repo_detail' },
              ],
            },
          },
        ],
      },
    }

    assert.doesNotThrow(() => {
      checker.triggerAtAssignment(analyzer, {}, urlAssignment, {}, {})
    })

    assert.strictEqual(Array.isArray(analyzer.entryPoints), true)
    assert.strictEqual(analyzer.entryPoints.length, 1)
    const markedParams = checker.sourceScope.value.map((s: any) => s.path).sort()
    assert.deepStrictEqual(markedParams, ['org_id', 'repo_id', 'request'])
  })

  it('supports root-relative urls.py and unwraps union view functions without duplicate sources', () => {
    const checker = new DjangoTaintChecker({})
    checker.triggerAtCompileUnit(
      {},
      {},
      {
        type: 'CompileUnit',
        loc: { sourcefile: 'urls.py' },
        body: [
          {
            type: 'VariableDeclaration',
            id: { type: 'Identifier', name: 're_path' },
            init: {
              type: 'ImportExpression',
              from: { type: 'Literal', value: 'django.urls' },
              imported: { type: 'Identifier', name: 're_path' },
            },
          },
        ],
      },
      {},
      {}
    )

    const v1 = makeViewFclos('handler_v1', 'views.py', ['request', 'item_id'])
    const v2 = makeViewFclos('handler_v2', 'views.py', ['request', 'item_id'])
    const analyzer: any = {
      entryPoints: [],
      processInstruction: () => ({ vtype: 'union', value: [v1, { vtype: 'undefine' }, v2] }),
    }

    checker.collectFuncViewEntrypointAndSource(analyzer, {}, {}, { type: 'Identifier', name: 'handler' }, [
      'item_id',
      'request',
    ])

    assert.strictEqual(analyzer.entryPoints.length, 2)
    // Exact 4 unique sources: (handler_v1: request, item_id) + (handler_v2: request, item_id)
    assert.strictEqual(checker.sourceScope.value.length, 4)
  })

  it('resolves pending function views from Windows backslash module keys in modules.members', () => {
    const checker = new DjangoTaintChecker({})
    const targetFn = makeViewFclos('pipeline_detail', 'C:\\repo\\demoapp\\views.py', ['request', 'pipe_id'])
    const members = new Map<string, any>([['C:\\repo\\demoapp\\views.py', { value: { pipeline_detail: targetFn } }]])

    let lookupCount = 0
    const analyzer: any = {
      topScope: { context: { modules: { members } } },
      processInstruction: () => {
        lookupCount += 1
        return { vtype: 'symbol', name: 'views.pipeline_detail' }
      },
    }
    const scope = { value: { views: { vtype: 'symbol' } } }
    const viewExpr = {
      type: 'MemberAccess',
      object: { type: 'Identifier', name: 'views' },
      property: { type: 'Identifier', name: 'pipeline_detail' },
    }

    checker.collectFuncViewEntrypointAndSource(analyzer, scope, {}, viewExpr, ['pipe_id'])
    assert.strictEqual(lookupCount, 1)
    checker.triggerAtEndOfCompileUnit(analyzer, scope, {}, {}, {})

    assert.strictEqual(analyzer.entryPoints.length, 1)
    assert.deepStrictEqual(checker.sourceScope.value.map((s: any) => s.path).sort(), ['pipe_id', 'request'])
  })

  it('resolves CBV package modules on Windows backslash paths and normalizes cbvSourceFiles for self.kwargs', () => {
    const checker = new DjangoTaintChecker({})
    const getMethod = makeViewFclos('get', 'C:\\repo\\demoapp\\views\\scan.py', ['self', 'request', 'kwargs'])
    const wrongAppMethod = makeViewFclos('get', 'C:\\repo\\otherapp\\handlers\\scan.py', ['self', 'request'])
    const members = new Map<string, any>([
      [
        'C:\\repo\\otherapp\\handlers\\scan.py',
        { value: { ScanDetailView: { vtype: 'class', value: { get: wrongAppMethod } } } },
      ],
      [
        'C:\\repo\\demoapp\\views\\scan.py',
        { value: { ScanDetailView: { vtype: 'class', value: { get: getMethod } } } },
      ],
    ])

    const analyzer: any = {
      entryPoints: [],
      topScope: { context: { modules: { members } } },
      processInstruction: () => ({ vtype: 'symbol' }),
    }
    const asViewCall = {
      type: 'CallExpression',
      callee: {
        type: 'MemberAccess',
        object: {
          type: 'MemberAccess',
          object: { type: 'Identifier', name: 'views' },
          property: { type: 'Identifier', name: 'ScanDetailView' },
        },
        property: { type: 'Identifier', name: 'as_view' },
      },
      arguments: [],
    }

    checker.collectClassViewEntrypointAndSource(analyzer, { value: {} }, {}, asViewCall, ['scan_id'])
    checker.triggerAtEndOfCompileUnit(analyzer, { value: {} }, {}, {}, {})

    assert.strictEqual(analyzer.entryPoints.length, 1)
    // Confirm the moduleName='views' hint matched `C:\repo\demoapp\views\scan.py` rather than `otherapp\handlers`
    assert.strictEqual(
      checker.sourceScope.value.some((s: any) => s.path === 'kwargs'),
      true
    )

    // Verify triggerAtMemberAccess taints self.kwargs even with mixed slash / drive case
    const prevReady = BasicRuleHandler.getPreprocessReady()
    BasicRuleHandler.setPreprocessReady(true)
    try {
      const resObj = new Unit({ vtype: 'object', sid: 'kwargs', qid: 'self.kwargs' })
      checker.triggerAtMemberAccess(
        analyzer,
        {},
        {
          type: 'MemberAccess',
          loc: { sourcefile: 'c:/repo/demoapp/views/scan.py' },
          object: { type: 'Identifier', name: 'self' },
          property: { type: 'Identifier', name: 'kwargs' },
        },
        {},
        { res: resObj }
      )
      assert.strictEqual(resObj.taint.isTainted, true)

      // Non-CBV files must NOT be tainted by self.kwargs access
      const nonCbvRes = new Unit({ vtype: 'object', sid: 'kwargs', qid: 'self.kwargs' })
      checker.triggerAtMemberAccess(
        analyzer,
        {},
        {
          type: 'MemberAccess',
          loc: { sourcefile: 'c:/repo/unrelated/helper.py' },
          object: { type: 'Identifier', name: 'self' },
          property: { type: 'Identifier', name: 'kwargs' },
        },
        {},
        { res: nonCbvRes }
      )
      assert.strictEqual(Boolean(nonCbvRes.taint?.isTainted), false)
    } finally {
      BasicRuleHandler.setPreprocessReady(prevReady)
    }
  })
})
