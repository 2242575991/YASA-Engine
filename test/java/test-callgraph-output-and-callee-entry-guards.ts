import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const CallgraphOutputStrategy = require('../../src/checker/common/output/callgraph-output-strategy')
const { getCalleeEntry } = require('../../src/checker/taint/java/callee-entry')

describe('CallgraphOutputStrategy stream safety & Java getCalleeEntry ast.fdef/NaN guards', function () {
  it('streams callgraph.json safely when reportDir is uncreated, nodes/edges are Maps or omitted, and values contain cycles', async function () {
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-cg-out-'))
    const nestedReportDir = path.join(tmpBase, 'nested', 'report')
    try {
      const cyclicNode: Record<string, unknown> = { id: 'n1', label: 'OrderService.submit' }
      cyclicNode.selfRef = cyclicNode
      cyclicNode.parent = { ignoredParent: true }

      const nodesMap = new Map<string, unknown>([['n1', cyclicNode]])
      const fakeCg = {
        dumpGraph: () => ({
          nodes: nodesMap,
          edges: undefined,
        }),
      }
      const resultManager = {
        getFindings: () => ({
          callgraph: [fakeCg],
        }),
      }

      const strategy = new CallgraphOutputStrategy()
      strategy.outputFindings(resultManager, '', { reportDir: nestedReportDir, dumpCG: true }, null)

      const outFile = path.join(nestedReportDir, 'callgraph.json')
      // Wait briefly for stream flush/close
      await new Promise((resolve) => setTimeout(resolve, 80))
      assert.strictEqual(fs.existsSync(outFile), true)
      const parsed = JSON.parse(fs.readFileSync(outFile, 'utf8'))
      assert.strictEqual(parsed.nodes.n1.label, 'OrderService.submit')
      assert.strictEqual(parsed.nodes.n1.selfRef, undefined)
      assert.deepStrictEqual(parsed.edges, {})
    } finally {
      fs.rmSync(tmpBase, { recursive: true, force: true })
    }
  })

  it('getCalleeEntry resolves ast.fdef frames and skips NaN/non-positive synthetic line numbers', function () {
    const fdefNode = {
      id: {
        name: 'handleOrder',
        loc: { sourcefile: 'OrderController.java', start: { line: Number.NaN, column: -3 } },
      },
      body: {
        loc: { sourcefile: 'OrderController.java', start: { line: 48, column: 4 } },
      },
      _meta: { nodehash: 'hash-48' },
    }
    const entry = getCalleeEntry({
      qid: '<global>.com.demo.OrderController.handleOrder',
      ast: { fdef: fdefNode },
    })

    assert.ok(entry, 'expected getCalleeEntry to resolve frame with ast.fdef')
    assert.strictEqual(entry.file, 'OrderController.java')
    assert.strictEqual(entry.line, 48)
    assert.strictEqual(entry.loc.start.column, 4)
    assert.strictEqual(entry.node._meta.nodehash, 'hash-48')
    assert.strictEqual(entry.name, 'handleOrder')
  })
})
