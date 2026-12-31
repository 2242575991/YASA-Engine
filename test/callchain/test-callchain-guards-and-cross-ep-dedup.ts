import * as assert from 'assert'
import { afterEach, describe, it } from 'mocha'

const Config = require('../../src/config')
const CallchainChecker = require('../../src/checker/callchain/callchain-checker')
const CallchainOutputStrategy = require('../../src/checker/common/output/callchain-output-strategy')

describe('CallchainChecker and CallchainOutputStrategy null guards, Windows paths, and cross-entrypoint dedup', () => {
  const origMaindir = Config.maindir
  const origMaindirPrefix = Config.maindirPrefix

  afterEach(() => {
    Config.maindir = origMaindir
    Config.maindirPrefix = origMaindirPrefix
  })

  it('normalizes Windows backslash and drive-case paths in toRelativePath while preserving POSIX relative paths', () => {
    const checker = new CallchainChecker({}, 'callchain_js')

    Config.maindirPrefix = ''
    Config.maindir = '/workspace/project'
    assert.strictEqual(checker.toRelativePath('/workspace/project/test_callchain.js'), '/test_callchain.js')

    Config.maindirPrefix = 'C:\\repo\\demo\\'
    Config.maindir = 'C:\\repo\\demo'
    assert.strictEqual(checker.toRelativePath('c:/repo/demo/src/api.ts'), 'src/api.ts')
    assert.strictEqual(checker.toRelativePath('c:\\repo\\demo\\src\\api.ts'), 'src/api.ts')
    assert.strictEqual(checker.toRelativePath(''), '')
  })

  it('survives null sinkFclos, cyclic parent ASTs, missing loc.start, and lowercase nodehash in callchain builders', () => {
    const checker = new CallchainChecker({}, 'callchain_js')
    const cycA: any = { type: 'CallExpression', id: { name: 'exec' } }
    const cycB: any = { type: 'ExpressionStatement' }
    cycA.parent = cycB
    cycB.parent = cycA

    assert.doesNotThrow(() => {
      const stack = checker.buildCallstackInfo([null, { sid: 'entryFn' }], cycA, null)
      assert.strictEqual(stack.length, 2)
      assert.strictEqual(stack[1].fullName, null)
      assert.strictEqual(stack[1].function, 'exec')

      const callSite = checker.buildSinkCallSiteInfo(cycA, undefined)
      assert.strictEqual(callSite.line, undefined)

      const sites = checker.buildCallsitesInfo([{ code: 'entryFn()', nodehash: 'hash_lc' }], { type: 'CallExpression' })
      assert.strictEqual(sites.length, 2)
      assert.strictEqual(sites[0].nodeHash, 'hash_lc')
    })
  })

  it('deduplicates across both dedupIndex and findings while keeping distinct sinkAttribute rules separate', () => {
    const sinkNode = {
      loc: { sourcefile: '/app/db.js', start: { line: 42 } },
      _meta: { nodehash: 'nh_42' },
    }
    const baseFinding = {
      line: 42,
      node: sinkNode,
      issuecause: 'callchain',
      entry_fclos: { qid: 'ep.handler' },
      entrypoint: { attribute: 'HTTP', filePath: '/app/db.js', functionName: 'handler' },
      sinkRule: 'db.query',
      sinkAttribute: ['SQLSinkA'],
    }

    // Null-safe when findings map is omitted on resultManager
    assert.strictEqual(CallchainOutputStrategy.isNewFinding({} as any, baseFinding), true)
    assert.strictEqual(CallchainOutputStrategy.isNewFinding({} as any, null), false)

    // Snapshot stored in dedupIndex (cross-entrypoint merge-coordinator state) suppresses exact duplicate
    const rmWithDedupIndex: any = {
      dedupIndex: { callchain: [baseFinding] },
      findings: {},
    }
    assert.strictEqual(CallchainOutputStrategy.isNewFinding(rmWithDedupIndex, { ...baseFinding }), false)

    // Distinct sinkAttribute at same callsite must NOT be suppressed
    assert.strictEqual(
      CallchainOutputStrategy.isNewFinding(rmWithDedupIndex, {
        ...baseFinding,
        sinkAttribute: ['SQLSinkB'],
      }),
      true
    )
  })
})
