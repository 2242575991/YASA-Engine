import * as assert from 'assert'
import { afterEach, beforeEach, describe, it } from 'mocha'

const Config = require('../../src/config')
const {
  findMcpEntryPointAndSource,
} = require('../../src/engine/analyzer/python/mcp/entrypoint-collector/mcp-default-entrypoint')
const {
  findInferenceAiStudioTplEntryPointAndSource,
  findInferenceTritonEntryPointAndSource,
} = require('../../src/engine/analyzer/python/inference/entrypoint-collector/inference-default-entrypoint')

describe('Python MCP and Inference entrypoint collectors null and ScopedStatement guards', () => {
  let prevEpAndSource: unknown

  beforeEach(() => {
    prevEpAndSource = Config.entryPointAndSourceAtSameTime
    Config.entryPointAndSourceAtSameTime = true
  })

  afterEach(() => {
    Config.entryPointAndSourceAtSameTime = prevEpAndSource
  })

  it('collects bare @mcp.tool MemberAccess decorators and nested tools without crashing on null AST fields', () => {
    const nullProtoFn = Object.assign(Object.create(null), {
      type: 'FunctionDefinition',
      id: null,
      _meta: null,
      parameters: [],
    })

    const bareMcpToolFn = {
      type: 'FunctionDefinition',
      id: { type: 'Identifier', name: 'query_db' },
      loc: { start: { line: 14, column: 0 }, end: { line: 20, column: 4 } },
      parameters: [{ type: 'VariableDeclaration', id: { type: 'Identifier', name: 'sql' } }],
      _meta: {
        decorators: [
          {
            type: 'MemberAccess',
            object: { type: 'Identifier', name: 'mcp' },
            property: { type: 'Identifier', name: 'tool' },
          },
        ],
      },
    }

    const nestedFactory = {
      type: 'FunctionDefinition',
      id: { type: 'Identifier', name: 'register_tools' },
      parameters: [],
      body: {
        type: 'ScopedStatement',
        body: [
          {
            type: 'FunctionDefinition',
            id: { type: 'Identifier', name: 'run_shell' },
            loc: { start: { line: 28, column: 4 }, end: { line: 34, column: 8 } },
            parameters: [{ type: 'VariableDeclaration', id: { type: 'Identifier', name: 'cmd' } }],
            _meta: {
              decorators: [
                {
                  type: 'CallExpression',
                  callee: {
                    type: 'MemberAccess',
                    object: { type: 'Identifier', name: 'server' },
                    property: { type: 'Identifier', name: 'call_tool' },
                  },
                  arguments: [],
                },
              ],
            },
          },
        ],
      },
    }

    const astMap = {
      '/repo/mcp_server.py': {
        body: [nullProtoFn, bareMcpToolFn, nestedFactory],
      },
    }

    const { mcpEntryPointArray, mcpEntryPointSourceArray } = findMcpEntryPointAndSource(astMap, '/repo')
    assert.strictEqual(mcpEntryPointArray.length, 2)
    assert.deepStrictEqual(
      mcpEntryPointArray.map((e: any) => e.functionName),
      ['query_db', 'run_shell']
    )
    assert.strictEqual(mcpEntryPointSourceArray.length, 2)
  })

  it('unwraps ScopedStatement class bodies and qualified MayaBaseHandler inheritance in AIStudio inference collector', () => {
    const astMap = {
      '/repo/infer/handler.py': {
        body: [
          {
            type: 'ClassDefinition',
            id: { type: 'Identifier', name: 'CustomMayaHandler' },
            supers: [
              {
                type: 'MemberAccess',
                object: { type: 'Identifier', name: 'maya' },
                property: { type: 'Identifier', name: 'MayaBaseHandler' },
              },
            ],
            body: {
              type: 'ScopedStatement',
              body: [
                {
                  type: 'FunctionDefinition',
                  id: { type: 'Identifier', name: 'predict_np' },
                  loc: { start: { line: 10, column: 4 }, end: { line: 18, column: 8 } },
                  parameters: [{ type: 'VariableDeclaration', id: { type: 'Identifier', name: 'payload' } }],
                },
              ],
            },
          },
        ],
      },
    }

    const res = findInferenceAiStudioTplEntryPointAndSource(astMap, '/repo')
    assert.strictEqual(res.inferenceAiStudioTplEntryPointArray.length, 1)
    assert.strictEqual(res.inferenceAiStudioTplEntryPointArray[0].functionName, 'predict_np')
    assert.strictEqual(res.inferenceAiStudioTplEntryPointSourceArray.length, 1)
  })

  it('unwraps ScopedStatement class bodies and TritonPythonModel subclasses in Triton inference collector', () => {
    const astMap = {
      '/repo/triton/model.py': {
        body: [
          {
            type: 'ClassDefinition',
            id: { type: 'Identifier', name: 'CustomTritonModel' },
            supers: [{ type: 'Identifier', name: 'TritonPythonModel' }],
            body: {
              type: 'ScopedStatement',
              body: [
                {
                  type: 'FunctionDefinition',
                  id: { type: 'Identifier', name: 'execute' },
                  loc: { start: { line: 22, column: 4 }, end: { line: 35, column: 8 } },
                  parameters: [{ type: 'VariableDeclaration', id: { type: 'Identifier', name: 'requests' } }],
                },
              ],
            },
          },
        ],
      },
    }

    const res = findInferenceTritonEntryPointAndSource(astMap, '/repo')
    assert.strictEqual(res.inferenceTritonEntryPointArray.length, 1)
    assert.strictEqual(res.inferenceTritonEntryPointArray[0].functionName, 'execute')
    assert.strictEqual(res.inferenceTritonEntryPointSourceArray.length, 1)
  })

  it('tolerates nullish filenameAstObj inputs safely', () => {
    assert.deepStrictEqual(findMcpEntryPointAndSource(null, '/repo'), {
      mcpEntryPointArray: [],
      mcpEntryPointSourceArray: [],
    })
    assert.deepStrictEqual(findInferenceAiStudioTplEntryPointAndSource(null as any, '/repo'), {
      inferenceAiStudioTplEntryPointArray: [],
      inferenceAiStudioTplEntryPointSourceArray: [],
    })
    assert.deepStrictEqual(findInferenceTritonEntryPointAndSource(undefined as any, '/repo'), {
      inferenceTritonEntryPointArray: [],
      inferenceTritonEntryPointSourceArray: [],
    })
  })
})
