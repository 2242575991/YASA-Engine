import * as assert from 'assert'
import { describe, it } from 'mocha'

const config = require('../../src/config')
const { Graph } = require('../../src/util/graph')
const fullCg = require('../../src/checker/common/full-callgraph-file-entrypoint')

describe('full-callgraph-file-entrypoint null, prototype, and cross-platform path guards', function () {
  it('prettyPrint handles prototypeless fclos, parent without ast, partial loc, and Windows backslash paths', function () {
    const nullProtoFclos = Object.create(null)
    nullProtoFclos.vtype = 'fclos'
    nullProtoFclos.parent = { vtype: 'scope' } // parent exists without `.ast`

    const winFdef = {
      name: 'runTask',
      loc: {
        sourcefile: 'C:\\workspace\\project\\src\\worker.py',
        start: { line: 10 },
        // `end` intentionally omitted to test partial loc safety
      },
    }

    const label = fullCg.prettyPrint(nullProtoFclos, winFdef, null, '', '', '')
    assert.ok(label.startsWith('runTask'), `unexpected label: ${label}`)
    assert.ok(label.includes('[worker.py : 10_undefined]'), `expected basename worker.py in label: ${label}`)
    assert.ok(!label.includes('workspace'), `Windows directory prefix leaked into label: ${label}`)
  })

  it('makeFullCallGraph restores analyzer.checkerManager and config.makeAllCG even when executeCall throws', function () {
    const originalManager = { sentinel: true }
    const prevMakeAllCG = config.makeAllCG
    const analyzer: Record<string, unknown> = {
      checkerManager: originalManager,
      ainfo: {},
      topScope: {
        context: {
          funcs: {
            brokenSym: { ast: {} }, // missing fdef
            throwingSym: {
              ast: { fdef: { type: 'FunctionDefinition' } },
              parent: null,
            },
          },
        },
      },
      initState: () => ({}),
      executeCall: () => {
        throw new Error('simulated executeCall failure')
      },
    }

    assert.throws(() => fullCg.makeFullCallGraph(analyzer), /simulated executeCall failure/)
    assert.strictEqual(analyzer.checkerManager, originalManager)
    assert.strictEqual(config.makeAllCG, false)
    config.makeAllCG = prevMakeAllCG
  })

  it('entrypoint helpers tolerate empty Map nodes, undefined maindirPrefix, and missing fileManager', function () {
    const prevPrefix = config.maindirPrefix
    config.maindirPrefix = undefined
    try {
      assert.deepStrictEqual(fullCg.getAllEntryPointsUsingCallGraph(null), [])

      const graph = new Graph()
      const fnDef = {
        id: { name: 'entryFn' },
        loc: { sourcefile: 'undefined_module.py', start: { line: 1 }, end: { line: 5 } },
      }
      const fnSym = { parent: { vtype: 'scope' }, ast: { fdef: fnDef } }
      graph.addNode('entryFn \\n[undefined_module.py : 1_5]', { funcDef: fnDef, funcSymbol: fnSym })

      const eps = fullCg.getAllEntryPointsUsingCallGraph(graph)
      assert.strictEqual(eps.length, 1)
      assert.strictEqual(eps[0].functionName, 'entryFn')
      assert.strictEqual(eps[0].filePath, 'undefined_module.py')

      const emptyGraph = new Graph()
      assert.deepStrictEqual(
        fullCg.getEntryPointsUsingCallGraphByLoc(
          [{ sourcefile: 'a.py', start: { line: 1 }, end: { line: 2 } }],
          emptyGraph,
          null
        ),
        []
      )
      assert.deepStrictEqual(fullCg.getEntryPointsUsingCallGraphByKeyWords(['token'], emptyGraph, null), [])
    } finally {
      config.maindirPrefix = prevPrefix
    }
  })
})
