import * as assert from 'assert'
import { describe, it } from 'mocha'

const converter = require('../../src/checker/common/ql-uast-convert/converter')

describe('ql-uast-convert/converter Windows paths, cycle, null-match, and array sourcefiles guards', function () {
  it('parses Windows drive-letter locations and initializes missing _meta without crashing', function () {
    const targetExpr: Record<string, any> = {
      type: 'CallExpression',
      loc: {
        start: { line: 12, column: 4 },
        end: { line: 12, column: 18 },
      },
      // `_meta` intentionally omitted
    }
    const root: Record<string, any> = {
      type: 'CompileUnit',
      body: [targetExpr],
      loc: {
        start: { line: 1, column: 0 },
        end: { line: 30, column: 0 },
      },
    }

    const matched = converter.convertToUAST(root, 'C:\\workspace\\demo\\app.py:12:4:12:18', 'source')
    assert.strictEqual(matched, targetExpr)
    assert.strictEqual(targetExpr._meta.isSource, true)
    assert.strictEqual(targetExpr._meta.sourcePos, 'C:\\workspace\\demo\\app.py:12:4:12:18')
  })

  it('returns null instead of crashing when location is malformed or out of AST line range', function () {
    const root = {
      type: 'CompileUnit',
      body: [],
      loc: { start: { line: 1, column: 0 }, end: { line: 5, column: 0 } },
    }
    assert.strictEqual(converter.convertToUAST(root, 'invalid-location', 'source'), null)
    assert.strictEqual(converter.convertToUAST(root, '/repo/app.py:99:0:100:5', 'sink'), null)
  })

  it('terminates cleanly on cyclic .parent and cyclic AST child references', function () {
    const nodeA: Record<string, any> = {
      type: 'BlockStatement',
      loc: { start: { line: 5, column: 0 }, end: { line: 10, column: 0 } },
    }
    const nodeB: Record<string, any> = {
      type: 'Identifier',
      loc: { start: { line: 7, column: 2 }, end: { line: 7, column: 8 } },
    }
    nodeA.body = [nodeB]
    nodeB.extraChild = nodeA // cyclic child
    nodeA.parent = nodeB // cyclic parent
    nodeB.parent = nodeA

    converter.introduceFlowConfig(
      {
        FlowConfig: {
          source: ['src/handler.py:7:2:7:8'],
          sink: ['src/handler.py:5:0:10:0'],
        },
      },
      nodeA,
      'C:\\repo\\src\\handler.py'
    )
    assert.strictEqual(nodeB._meta.isSource, true)
    assert.strictEqual(nodeA._meta.isSink, true)
  })

  it('supports array FlowConfig.sourcefiles and continues scanning subsequent files after empty file scopes', function () {
    const sourceIdentifier = {
      type: 'Identifier',
      _meta: { isSource: true },
      loc: { sourcefile: 'C:\\repo\\b.py', start: { line: 3, column: 2 }, end: { line: 3, column: 6 } },
    }
    const fnAst = {
      type: 'FunctionDefinition',
      parameters: [{ type: 'Identifier', name: 'req' }],
      body: [sourceIdentifier],
      loc: { sourcefile: 'C:\\repo\\b.py', start: { line: 2, column: 0 }, end: { line: 4, column: 0 } },
    }
    const mainFclos = {
      id: 'handle',
      vtype: 'fclos',
      ast: { node: fnAst },
    }
    const emptyFileScope = { vtype: 'scope', value: {} }
    const activeFileScope = { vtype: 'scope', value: { handle: mainFclos } }

    const executed: string[] = []
    const analyzer = {
      symbolTable: new Map<string, unknown>([
        ['uuid-a', emptyFileScope],
        ['uuid-b', activeFileScope],
      ]),
      initState: () => ({}),
      processInstruction: (_scope: unknown, param: any) => ({ paramName: param.name }),
      executeCall: (_ast: unknown, fclos: any, _state: unknown, _scope: unknown, callInfo: any) => {
        executed.push(`${fclos.id}:${callInfo.callArgs.args.length}`)
      },
    }

    converter.calcEntryPointAndRun(
      {
        FlowConfig: {
          sourcefiles: ['a.py', 'b.py'],
        },
      },
      {
        'C:\\repo\\a.py': { uuid: 'uuid-a' },
        'C:\\repo\\b.py': { uuid: 'uuid-b' },
      },
      analyzer
    )

    assert.deepStrictEqual(executed, ['handle:1'])
  })
})
