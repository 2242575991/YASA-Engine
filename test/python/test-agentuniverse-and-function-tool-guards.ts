import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const config = require('../../src/config')
const AgentUniverseEntryPoint = require('../../src/engine/analyzer/python/agentuniverse/entrypoint-collector/agentuniverse-entrypoint')
const FunctionToolEntryPoint = require('../../src/engine/analyzer/python/common/entrypoint-collector/function-tool-entrypoint')

describe('AgentUniverse and function-tool collector Windows path and ScopedStatement guards', () => {
  it('strips Windows leading backslashes/dots in normalizeModuleName and moduleNameFromFilename', () => {
    assert.strictEqual(AgentUniverseEntryPoint._testOnly.normalizeModuleName('/\\pkg\\my_agent.py'), 'pkg.my_agent')
    assert.strictEqual(
      AgentUniverseEntryPoint._testOnly.moduleNameFromFilename('C:\\repo\\agents\\planner.py', 'C:\\repo'),
      'agents.planner'
    )
    assert.strictEqual(
      AgentUniverseEntryPoint._testOnly.moduleNameFromFilename('C:/repo/agents/__init__.py', 'C:\\repo'),
      'agents'
    )
  })

  it('collects AgentUniverse lifecycle entrypoints from ScopedStatement class bodies and StringLiteral imports', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-au-test-'))
    try {
      fs.writeFileSync(
        path.join(tmpDir, 'agent.yaml'),
        ['name: demo_agent', 'metadata:', '  module: pkg.demo_agent', '  class: DemoAgent'].join('\n'),
        'utf8'
      )
      const pyPath = path.join(tmpDir, 'pkg', 'demo_agent.py')
      const filenameAstObj = {
        [pyPath]: {
          body: {
            type: 'ScopedStatement',
            body: [
              {
                type: 'VariableDeclaration',
                id: { type: 'Identifier', name: 'AgentTemplate' },
                init: {
                  type: 'ImportExpression',
                  from: { type: 'StringLiteral', value: 'agentuniverse.agent.template.agent_template' },
                  imported: { type: 'Identifier', name: 'AgentTemplate' },
                },
              },
              {
                type: 'ClassDefinition',
                id: { type: 'Identifier', name: 'DemoAgent' },
                supers: [{ type: 'Identifier', name: 'AgentTemplate' }],
                body: {
                  type: 'ScopedStatement',
                  body: [
                    {
                      type: 'FunctionDefinition',
                      id: { type: 'Identifier', name: 'customized_execute' },
                      loc: { start: { line: 10 }, end: { line: 18 } },
                    },
                  ],
                },
              },
            ],
          },
        },
      }

      const { agentUniverseEntryPointArray } = AgentUniverseEntryPoint.findAgentUniverseEntryPointAndSource(
        filenameAstObj,
        tmpDir
      )
      assert.strictEqual(agentUniverseEntryPointArray.length, 1)
      assert.strictEqual((agentUniverseEntryPointArray[0] as any).functionName, 'customized_execute')
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('safely handles non-existent project directories without throwing in AgentUniverse collector', () => {
    const missingDir = path.join(os.tmpdir(), 'yasa-nonexistent-au-dir-99999')
    const res = AgentUniverseEntryPoint.findAgentUniverseEntryPointAndSource({}, missingDir)
    assert.deepStrictEqual(res.agentUniverseEntryPointArray, [])
  })

  it('collects nested @function_tool / @mcp.tool definitions across mixed Windows/POSIX paths and StringLiteral name_override', () => {
    const prevSameTime = config.entryPointAndSourceAtSameTime
    config.entryPointAndSourceAtSameTime = true
    try {
      const filenameAstObj = {
        'C:/workspace/tools/agent_tools.py': {
          body: {
            type: 'ScopedStatement',
            body: [
              {
                type: 'ClassDefinition',
                id: { type: 'Identifier', name: 'ToolSuite' },
                body: {
                  type: 'ScopedStatement',
                  body: [
                    {
                      type: 'FunctionDefinition',
                      id: { type: 'Identifier', name: 'run_query' },
                      parameters: [
                        { type: 'VariableDeclaration', id: { type: 'Identifier', name: 'self' } },
                        { type: 'VariableDeclaration', id: { type: 'Identifier', name: 'sql' } },
                      ],
                      _meta: {
                        decorators: [
                          {
                            type: 'CallExpression',
                            callee: { type: 'Identifier', name: 'function_tool' },
                            arguments: [
                              {
                                type: 'VariableDeclaration',
                                id: { type: 'Identifier', name: 'name_override' },
                                init: { type: 'StringLiteral', value: 'sql_query_tool' },
                              },
                            ],
                          },
                        ],
                      },
                      loc: { start: { line: 14 }, end: { line: 22 } },
                    },
                  ],
                },
              },
            ],
          },
        },
      }

      const { functionToolEntryPointArray, functionToolEntryPointSourceArray } =
        FunctionToolEntryPoint.findFunctionToolEntryPointAndSource(filenameAstObj, 'C:\\workspace')

      assert.strictEqual(functionToolEntryPointArray.length, 1)
      assert.strictEqual(functionToolEntryPointArray[0].filePath, '/tools/agent_tools.py')
      assert.strictEqual(functionToolEntryPointArray[0].functionName, 'run_query')
      assert.strictEqual((functionToolEntryPointArray[0] as any).toolName, 'sql_query_tool')
      assert.ok(functionToolEntryPointSourceArray.some((src: any) => src.path === 'sql'))
    } finally {
      config.entryPointAndSourceAtSameTime = prevSameTime
    }
  })
})
