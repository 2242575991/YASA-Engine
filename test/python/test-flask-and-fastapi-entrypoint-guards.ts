import * as assert from 'assert'
import { afterEach, beforeEach, describe, it } from 'mocha'

const Config = require('../../src/config')
const {
  findFlaskEntryPointAndSource,
} = require('../../src/engine/analyzer/python/flask/entrypoint-collector/flask-default-entrypoint')
const {
  findFastApiEntryPointAndSource,
} = require('../../src/engine/analyzer/python/fastapi/entrypoint-collector/fastapi-entrypoint')

describe('Flask and FastAPI entrypoint collectors typed instances, ScopedStatement views, and path guards', () => {
  let prevEpAndSource: unknown

  beforeEach(() => {
    prevEpAndSource = Config.entryPointAndSourceAtSameTime
    Config.entryPointAndSourceAtSameTime = true
  })

  afterEach(() => {
    Config.entryPointAndSourceAtSameTime = prevEpAndSource
  })

  it('collects Flask ScopedStatement class views with qualified flask_restx.Resource supers and @app.before_request() call hooks', () => {
    const astMap = {
      '/repo/app/views.py': {
        body: [
          {
            type: 'FunctionDefinition',
            id: { type: 'Identifier', name: 'init_db' },
            parameters: [],
            _meta: {
              decorators: [
                {
                  type: 'CallExpression',
                  callee: {
                    type: 'MemberAccess',
                    object: { type: 'Identifier', name: 'app' },
                    property: { type: 'Identifier', name: 'before_request' },
                  },
                  arguments: [],
                },
              ],
            },
            body: {
              type: 'ScopedStatement',
              body: [
                {
                  type: 'AssignmentExpression',
                  operator: '=',
                  left: {
                    type: 'MemberAccess',
                    object: { type: 'Identifier', name: 'g' },
                    property: { type: 'Identifier', name: 'db' },
                  },
                  right: { type: 'Identifier', name: 'conn' },
                },
              ],
            },
          },
          {
            type: 'ClassDefinition',
            id: { type: 'Identifier', name: 'OrderResource' },
            supers: [
              {
                type: 'MemberAccess',
                object: { type: 'Identifier', name: 'flask_restx' },
                property: { type: 'Identifier', name: 'Resource' },
              },
            ],
            body: {
              type: 'ScopedStatement',
              body: [
                {
                  type: 'FunctionDefinition',
                  id: { type: 'Identifier', name: 'post' },
                  loc: { start: { line: 22, column: 4 }, end: { line: 30, column: 8 } },
                  parameters: [{ type: 'VariableDeclaration', id: { type: 'Identifier', name: 'order_id' } }],
                },
              ],
            },
          },
        ],
      },
    }

    const res = findFlaskEntryPointAndSource(astMap, '/repo')
    assert.strictEqual(res.flaskEntryPointArray.length, 1)
    assert.strictEqual(res.flaskEntryPointArray[0].functionName, 'post')
    assert.strictEqual(res.flaskLifespanGlobalAssignments.length, 1)
    assert.strictEqual(res.flaskEntryPointSourceArray.length, 1)
  })

  it('collects PEP 526 typed FastAPI/APIRouter instances, nested create_app routes, and mixed Windows/POSIX paths', () => {
    const astMap = {
      'D:/service/app/api.py': {
        body: [
          {
            type: 'VariableDeclaration',
            id: { type: 'Identifier', name: 'FastAPI' },
            init: {
              type: 'ImportExpression',
              from: { type: 'StringLiteral', value: 'fastapi' },
              imported: { type: 'Identifier', name: 'FastAPI' },
            },
          },
          {
            type: 'FunctionDefinition',
            id: { type: 'Identifier', name: 'create_app' },
            parameters: [],
            body: {
              type: 'ScopedStatement',
              body: [
                {
                  type: 'VariableDeclaration',
                  id: { type: 'Identifier', name: 'app' },
                  init: {
                    type: 'CallExpression',
                    callee: { type: 'Identifier', name: 'FastAPI' },
                    arguments: [],
                  },
                },
                {
                  type: 'FunctionDefinition',
                  id: { type: 'Identifier', name: 'search_items' },
                  loc: { start: { line: 18, column: 4 }, end: { line: 24, column: 8 } },
                  parameters: [{ type: 'VariableDeclaration', id: { type: 'Identifier', name: 'q' } }],
                  _meta: {
                    decorators: [
                      {
                        type: 'CallExpression',
                        callee: {
                          type: 'MemberAccess',
                          object: { type: 'Identifier', name: 'app' },
                          property: { type: 'Identifier', name: 'api_route' },
                        },
                        arguments: [{ type: 'StringLiteral', value: '/items' }],
                      },
                    ],
                  },
                },
              ],
            },
          },
        ],
      },
    }

    const res = findFastApiEntryPointAndSource(astMap, 'D:\\service')
    assert.strictEqual(res.fastApiEntryPointArray.length, 1)
    assert.strictEqual(res.fastApiEntryPointArray[0].functionName, 'search_items')
    assert.ok(res.fastApiEntryPointArray[0].filePath.endsWith('api.py'))
    assert.ok(!res.fastApiEntryPointArray[0].filePath.includes('D:/service'))
    assert.strictEqual(res.fastApiEntryPointSourceArray.length, 1)
  })

  it('supports Flask @app.head/@app.options and StringLiteral @app.patch route decorators while ignoring non-route patch calls', () => {
    const astMap = {
      '/repo/app/routes.py': {
        body: [
          {
            type: 'FunctionDefinition',
            id: { type: 'Identifier', name: 'check_health' },
            parameters: [],
            _meta: {
              decorators: [
                {
                  type: 'CallExpression',
                  callee: {
                    type: 'MemberAccess',
                    object: { type: 'Identifier', name: 'app' },
                    property: { type: 'Identifier', name: 'head' },
                  },
                  arguments: [{ type: 'StringLiteral', value: '/health' }],
                },
              ],
            },
          },
          {
            type: 'FunctionDefinition',
            id: { type: 'Identifier', name: 'update_profile' },
            parameters: [{ type: 'VariableDeclaration', id: { type: 'Identifier', name: 'bio' } }],
            _meta: {
              decorators: [
                {
                  type: 'CallExpression',
                  callee: {
                    type: 'MemberAccess',
                    object: { type: 'Identifier', name: 'bp' },
                    property: { type: 'Identifier', name: 'patch' },
                  },
                  arguments: [{ type: 'StringLiteral', value: '/profile' }],
                },
              ],
            },
          },
          {
            type: 'FunctionDefinition',
            id: { type: 'Identifier', name: 'test_mocked' },
            parameters: [],
            _meta: {
              decorators: [
                {
                  type: 'CallExpression',
                  callee: {
                    type: 'MemberAccess',
                    object: { type: 'Identifier', name: 'mock' },
                    property: { type: 'Identifier', name: 'patch' },
                  },
                  arguments: [{ type: 'StringLiteral', value: 'os.system' }],
                },
              ],
            },
          },
        ],
      },
    }

    const res = findFlaskEntryPointAndSource(astMap, '/repo')
    assert.deepStrictEqual(
      res.flaskEntryPointArray.map((e: any) => e.functionName),
      ['check_health', 'update_profile']
    )
  })

  it('extracts lifespan global assignments from typed FastAPI(lifespan=...) VariableDeclarations', () => {
    const astMap = {
      '/repo/app/main.py': {
        body: [
          {
            type: 'VariableDeclaration',
            id: { type: 'Identifier', name: 'FastAPI' },
            init: {
              type: 'ImportExpression',
              from: { type: 'Literal', value: 'fastapi' },
              imported: { type: 'Identifier', name: 'FastAPI' },
            },
          },
          {
            type: 'FunctionDefinition',
            id: { type: 'Identifier', name: 'app_lifespan' },
            parameters: [],
            body: [
              { type: 'VariableDeclaration', id: 'shared_pool' },
              {
                type: 'AssignmentExpression',
                operator: '=',
                left: { type: 'Identifier', name: 'shared_pool' },
                right: { type: 'Identifier', name: 'pool_instance' },
              },
            ],
          },
          {
            type: 'VariableDeclaration',
            id: { type: 'Identifier', name: 'app' },
            init: {
              type: 'CallExpression',
              callee: { type: 'Identifier', name: 'FastAPI' },
              arguments: [
                {
                  type: 'VariableDeclaration',
                  id: { type: 'Identifier', name: 'lifespan' },
                  init: { type: 'Identifier', name: 'app_lifespan' },
                },
              ],
            },
          },
        ],
      },
    }

    const res = findFastApiEntryPointAndSource(astMap, '/repo')
    assert.strictEqual(res.lifespanGlobalAssignments.length, 1)
    assert.strictEqual(res.lifespanGlobalAssignments[0].assignmentNode.left.name, 'shared_pool')
  })
})
