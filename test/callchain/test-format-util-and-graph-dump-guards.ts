import assert from 'assert'
import path from 'path'
import { describe, it } from 'mocha'
import { buildYasaPrefix, formatSeparator } from '../../src/util/format-util'
import { Graph } from '../../src/util/graph'

const Config = require('../../src/config')

describe('format-util and Graph.dumpGraph guards', () => {
  it('clamps formatSeparator padding when title length exceeds 60 characters without RangeError', () => {
    const longTitle = 'A'.repeat(72)
    const formatted = formatSeparator(longTitle)
    assert.ok(formatted.includes(`  ${longTitle}  `))

    const exactBoundary = 'B'.repeat(60)
    const boundaryOut = formatSeparator(exactBoundary)
    assert.ok(boundaryOut.includes(`  ${exactBoundary}  `))

    const emptyOut = formatSeparator('')
    assert.ok(emptyOut.includes('='.repeat(64)))

    assert.strictEqual(buildYasaPrefix('preProcess..parseCode'), '[YASA][preProcess][parseCode]')
    assert.strictEqual(buildYasaPrefix(['analyze', '', 'output']), '[YASA][analyze][output]')
    assert.strictEqual(buildYasaPrefix(undefined), '[YASA]')
  })

  it('dumps Graph nodes and edges cleanly when opts are omitted or null', () => {
    const g = new Graph()
    const caller = g.addNode('pkg.Caller.run')
    const callee = g.addNode('pkg.Callee.exec', null)
    g.addEdge(caller, callee)
    g.addEdge(callee, caller, null)

    const dumped = g.dumpGraph()
    assert.ok(dumped.nodes['pkg.Caller.run'])
    assert.ok(dumped.nodes['pkg.Callee.exec'])
    assert.strictEqual(dumped.nodes['pkg.Caller.run'].fullName, 'pkg.Caller.run')
    assert.ok(dumped.edges['pkg.Caller.run->pkg.Callee.exec'])
    assert.deepStrictEqual(dumped.edges['pkg.Caller.run->pkg.Callee.exec'].callSite, { loc: undefined })
  })

  it('falls back to funcSymbol.qid for fullName when logicalQid is absent', () => {
    const g = new Graph()
    g.addNode('pyHandler', {
      funcDef: { name: 'handler', loc: { sourcefile: 'app/views.py', start: { line: 10, column: 0 } } },
      funcSymbol: { qid: 'app.views.handler' },
    })
    g.addNode('javaHandler', {
      funcDef: { name: 'handle', loc: { sourcefile: 'Controller.java', start: { line: 20, column: 2 } } },
      funcSymbol: { qid: 'physical.Controller.handle', logicalQid: 'com.example.Controller.handle' },
    })

    const dumped = g.dumpGraph()
    assert.strictEqual(dumped.nodes.pyHandler.fullName, 'app.views.handler')
    assert.strictEqual(dumped.nodes.javaHandler.fullName, 'com.example.Controller.handle')
  })

  it('normalizes relative callSite paths to forward slashes and ignores nullish addEdge endpoints', () => {
    const savedMaindir = Config.maindir
    const fakeRoot = path.resolve('/tmp/yasa-graph-project')
    Config.maindir = fakeRoot
    try {
      const g = new Graph()
      const a = g.addNode('mod.a')
      const b = g.addNode('mod.b')
      g.addEdge(a, undefined as any)
      g.addEdge(null as any, b)
      assert.strictEqual(g.getEdgesAsArray().length, 0)

      const nestedFile = path.join(fakeRoot, 'src', 'service', 'worker.ts')
      g.addEdge(a, b, {
        callSite: {
          loc: {
            sourcefile: nestedFile,
            start: { line: 42, column: 4 },
          },
        },
      })
      const edges = g.getEdgesAsArray()
      assert.strictEqual(edges.length, 1)
      assert.strictEqual(edges[0].id, 'mod.a->mod.b@loc:src/service/worker.ts:42:4')
    } finally {
      Config.maindir = savedMaindir
    }
  })
})
