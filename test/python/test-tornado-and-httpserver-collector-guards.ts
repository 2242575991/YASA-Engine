import * as assert from 'assert'
import { describe, it } from 'mocha'

const config = require('../../src/config')
const TornadoEntryPoint = require('../../src/engine/analyzer/python/tornado/entrypoint-collector/tornado-entrypoint')
const HttpServerEntryPoint = require('../../src/engine/analyzer/python/httpserver/entrypoint-collector/httpserver-entrypoint')
const { isPreparedBodyRead } = require('../../src/checker/taint/python/tornado-util')

describe('Tornado and http.server entrypoint collector ScopedStatement and qualified-base guards', () => {
  it('unwraps ScopedStatement class bodies for Tornado RequestHandler and WebSocketHandler subclasses', () => {
    const prevSameTime = config.entryPointAndSourceAtSameTime
    config.entryPointAndSourceAtSameTime = false
    try {
      const msgRead = {
        type: 'MemberAccess',
        object: { type: 'Identifier', name: 'self' },
        property: { type: 'Identifier', name: 'payload' },
      }
      const requestBody = {
        type: 'MemberAccess',
        object: {
          type: 'MemberAccess',
          object: { type: 'Identifier', name: 'self' },
          property: { type: 'Identifier', name: 'request' },
        },
        property: { type: 'Identifier', name: 'body' },
      }

      const filenameAstObj = {
        '/app/handlers.py': {
          type: 'CompileUnit',
          body: [
            {
              type: 'ClassDefinition',
              id: { type: 'Identifier', name: 'ApiHandler' },
              supers: [
                {
                  type: 'MemberAccess',
                  object: {
                    type: 'MemberAccess',
                    object: { type: 'Identifier', name: 'tornado' },
                    property: { type: 'Identifier', name: 'web' },
                  },
                  property: { type: 'Identifier', name: 'RequestHandler' },
                },
              ],
              body: {
                type: 'ScopedStatement',
                body: [
                  {
                    type: 'FunctionDefinition',
                    id: { type: 'Identifier', name: 'prepare' },
                    parameters: [{ type: 'VariableDeclaration', id: { type: 'Identifier', name: 'self' } }],
                    body: {
                      type: 'ScopedStatement',
                      body: [
                        {
                          type: 'AssignmentExpression',
                          operator: '=',
                          left: {
                            type: 'MemberAccess',
                            object: { type: 'Identifier', name: 'self' },
                            property: { type: 'Identifier', name: 'payload' },
                          },
                          right: requestBody,
                        },
                      ],
                    },
                  },
                  {
                    type: 'FunctionDefinition',
                    id: { type: 'Identifier', name: 'post' },
                    parameters: [{ type: 'VariableDeclaration', id: { type: 'Identifier', name: 'self' } }],
                    body: { type: 'ScopedStatement', body: [msgRead] },
                    loc: { start: { line: 20 }, end: { line: 25 } },
                  },
                ],
              },
            },
            {
              type: 'ClassDefinition',
              id: { type: 'Identifier', name: 'LiveSocketHandler' },
              supers: [
                {
                  type: 'MemberAccess',
                  object: {
                    type: 'MemberAccess',
                    object: { type: 'Identifier', name: 'tornado' },
                    property: { type: 'Identifier', name: 'websocket' },
                  },
                  property: { type: 'Identifier', name: 'WebSocketHandler' },
                },
              ],
              body: {
                type: 'ScopedStatement',
                body: [
                  {
                    type: 'FunctionDefinition',
                    id: { type: 'Identifier', name: 'on_message' },
                    parameters: [
                      { type: 'VariableDeclaration', id: { type: 'Identifier', name: 'self' } },
                      { type: 'VariableDeclaration', id: { type: 'Identifier', name: 'message' } },
                    ],
                    body: [],
                    loc: { start: { line: 35 }, end: { line: 40 } },
                  },
                ],
              },
            },
          ],
        },
      }

      const { tornadoEntryPointArray } = TornadoEntryPoint.findTornadoEntryPointAndSource(filenameAstObj, '/app')
      const fnNames = tornadoEntryPointArray.map((ep: any) => ep.functionName)
      assert.deepStrictEqual(fnNames, ['prepare', 'post', 'on_message'])
      assert.strictEqual(isPreparedBodyRead(msgRead), true)
    } finally {
      config.entryPointAndSourceAtSameTime = prevSameTime
    }
  })

  it('collects Tornado parameter sources dynamically when config.entryPointAndSourceAtSameTime is toggled at runtime', () => {
    const prevSameTime = config.entryPointAndSourceAtSameTime
    config.entryPointAndSourceAtSameTime = true
    try {
      const filenameAstObj = {
        '/app/ws.py': {
          body: [
            {
              type: 'ClassDefinition',
              id: { type: 'Identifier', name: 'ChatSocket' },
              supers: [{ type: 'Identifier', name: 'WebSocketHandler' }],
              body: {
                type: 'ScopedStatement',
                body: [
                  {
                    type: 'FunctionDefinition',
                    id: { type: 'Identifier', name: 'on_message' },
                    parameters: [
                      { type: 'VariableDeclaration', id: { type: 'Identifier', name: 'self' } },
                      { type: 'VariableDeclaration', id: { type: 'Identifier', name: 'msg' } },
                    ],
                    body: [],
                  },
                ],
              },
            },
          ],
        },
      }
      const { tornadoEntryPointArray, tornadoEntryPointSourceArray } = TornadoEntryPoint.findTornadoEntryPointAndSource(
        filenameAstObj,
        '/app'
      )
      assert.strictEqual(tornadoEntryPointArray.length, 1)
      assert.ok(tornadoEntryPointSourceArray.some((src: any) => src.path === 'msg'))
    } finally {
      config.entryPointAndSourceAtSameTime = prevSameTime
    }
  })

  it('recognizes qualified http.server / socketserver base classes and ScopedStatement bodies in httpserver-entrypoint', () => {
    const filenameAstObj = {
      '/srv/app.py': {
        body: [
          {
            type: 'ClassDefinition',
            id: { type: 'Identifier', name: 'CustomServer' },
            supers: [
              {
                type: 'MemberAccess',
                object: { type: 'Identifier', name: 'socketserver' },
                property: { type: 'Identifier', name: 'ThreadingTCPServer' },
              },
            ],
            body: { type: 'ScopedStatement', body: [] },
          },
          {
            type: 'ClassDefinition',
            id: { type: 'Identifier', name: 'QualifiedHandler' },
            supers: [
              {
                type: 'MemberAccess',
                object: {
                  type: 'MemberAccess',
                  object: { type: 'Identifier', name: 'http' },
                  property: { type: 'Identifier', name: 'server' },
                },
                property: { type: 'Identifier', name: 'BaseHTTPRequestHandler' },
              },
            ],
            body: {
              type: 'ScopedStatement',
              body: [
                {
                  type: 'FunctionDefinition',
                  id: { type: 'Identifier', name: 'do_POST' },
                  body: [],
                  loc: { start: { line: 12 }, end: { line: 19 } },
                },
              ],
            },
          },
        ],
      },
      '/srv/sdk_stub.py': {
        body: [
          {
            type: 'ClassDefinition',
            id: { type: 'Identifier', name: 'BaseHTTPRequestHandler' },
            supers: [{ type: 'Identifier', name: 'StreamRequestHandler' }],
            body: [],
          },
        ],
      },
    }

    const files = HttpServerEntryPoint.findFilesWithHttpHandlers(filenameAstObj, '/srv')
    assert.deepStrictEqual(files, ['/srv/app.py'])

    const { httpServerEntryPointArray } = HttpServerEntryPoint.findHttpServerEntryPointAndSource(filenameAstObj, '/srv')
    const summary = httpServerEntryPointArray.map((ep: any) => `${ep.filePath}:${ep.functionName}`)
    assert.deepStrictEqual(summary, ['/app.py:__init__', '/app.py:do_POST'])
  })

  it('supports MemberAccess super nodes in isHttpHandlerClass runtime checks', () => {
    const cls = {
      vtype: 'class',
      ast: {
        cdef: {
          type: 'ClassDefinition',
          supers: [
            {
              type: 'MemberAccess',
              object: { type: 'Identifier', name: 'server_mod' },
              property: { type: 'Identifier', name: 'SimpleHTTPRequestHandler' },
            },
          ],
        },
      },
    }
    assert.strictEqual(HttpServerEntryPoint.isHttpHandlerClass(cls), true)
  })
})
