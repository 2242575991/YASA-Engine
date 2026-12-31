import * as assert from 'assert'
import { describe, it } from 'mocha'

const {
  getEggHttpEntryPointsAndSources,
  isJsFileWithControllerPathCorrespond,
  getEggCamelResult,
} = require('../../src/engine/analyzer/javascript/egg/entrypoint-collector/egg-http')

describe('Egg HTTP entrypoint collector cross-platform and return-shape guards', () => {
  it('returns consistent selfCollectEntryPoints and selfCollectTaintSource arrays on empty or null fileManager', () => {
    const emptyRes = getEggHttpEntryPointsAndSources({}, {})
    assert.deepStrictEqual(emptyRes.selfCollectEntryPoints, [])
    assert.deepStrictEqual(emptyRes.selfCollectTaintSource, [])

    const nullRes = getEggHttpEntryPointsAndSources(null as any, null)
    assert.deepStrictEqual(nullRes.selfCollectEntryPoints, [])
    assert.deepStrictEqual(nullRes.selfCollectTaintSource, [])
  })

  it('matches Windows backslash paths, dotted parent directories, and kebab-case Egg controller filenames', () => {
    assert.strictEqual(getEggCamelResult('user_profile'), 'userProfile')
    assert.strictEqual(getEggCamelResult('user-profile'), 'userProfile')

    assert.strictEqual(
      isJsFileWithControllerPathCorrespond(
        'D:\\workspace\\.hidden\\my.service.v2\\app\\controller\\admin\\user-profile.js',
        'app.controller.admin.userProfile.detail'
      ),
      true
    )
    assert.strictEqual(
      isJsFileWithControllerPathCorrespond(
        'D:\\workspace\\my.service.v2\\app\\controller\\order_list.ts',
        'orderList.query'
      ),
      true
    )
  })

  it('collects StringLiteral route actions and assigned FunctionDefinition parameters on Windows paths', () => {
    const routerAst = {
      type: 'CompileUnit',
      body: [
        {
          type: 'CallExpression',
          callee: {
            type: 'MemberAccess',
            object: { type: 'Identifier', name: 'router' },
            property: { type: 'Identifier', name: 'post' },
          },
          arguments: [
            { type: 'StringLiteral', value: '/api/user-profile' },
            { type: 'StringLiteral', value: 'controller.userProfile.save' },
          ],
        },
      ],
    }

    const assignedFn: any = {
      type: 'FunctionDefinition',
      id: null,
      parameters: [
        {
          type: 'VariableDeclaration',
          id: { type: 'Identifier', name: 'ctx' },
          loc: { start: { line: 12, column: 22 }, end: { line: 12, column: 25 } },
        },
      ],
      body: [],
    }
    const assignExpr: any = {
      type: 'AssignmentExpression',
      operator: '=',
      left: {
        type: 'MemberAccess',
        object: { type: 'Identifier', name: 'exports' },
        property: { type: 'Identifier', name: 'save' },
      },
      right: assignedFn,
    }
    assignedFn.parent = assignExpr

    const controllerAst = {
      type: 'CompileUnit',
      body: [assignExpr],
    }

    const fileManager = {
      'D:\\egg.proj\\app\\router.js': { astNode: routerAst },
      'D:\\egg.proj\\app\\controller\\user-profile.js': { astNode: controllerAst },
      'D:\\egg.proj\\app\\public\\bundle.js': { astNode: null },
    }

    const res = getEggHttpEntryPointsAndSources(fileManager, {})
    assert.strictEqual(res.selfCollectEntryPoints.length, 1)
    assert.deepStrictEqual(res.selfCollectEntryPoints[0], {
      attribute: 'HTTP',
      filePath: '/app/controller/user-profile.js',
      functionName: 'save',
    })
    const paramSource = res.selfCollectTaintSource.find((s: any) => s.scopeFunc === 'save')
    assert.ok(paramSource)
    assert.strictEqual(paramSource.path, 'ctx')
    assert.strictEqual(paramSource.scopeFile, '/app/controller/user-profile.js')
  })

  it('ignores malformed router CallExpressions with fewer than 2 arguments or missing astNode entries', () => {
    const routerAst = {
      type: 'CompileUnit',
      body: [
        {
          type: 'CallExpression',
          callee: {
            type: 'MemberAccess',
            object: { type: 'Identifier', name: 'router' },
            property: { type: 'Identifier', name: 'get' },
          },
          arguments: [{ type: 'Literal', value: '/ping' }],
        },
      ],
    }
    const res = getEggHttpEntryPointsAndSources({ 'app/router.js': { astNode: routerAst }, 'app/bad.js': null }, {})
    assert.deepStrictEqual(res.selfCollectEntryPoints, [])
    assert.deepStrictEqual(res.selfCollectTaintSource, [])
  })
})
