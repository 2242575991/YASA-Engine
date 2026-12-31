import * as assert from 'assert'
import { describe, it } from 'mocha'
import { snapshotFinding } from '../../src/engine/analyzer/common/finding-snapshot'
import { createFindingsCheckpointDocument } from '../../src/engine/analyzer/common/findings-checkpoint'

describe('snapshotFinding null/fdef guards and findings-checkpoint BigInt/bucket safety', () => {
  it('safely returns nullish or primitive finding inputs in snapshotFinding without throwing', () => {
    assert.strictEqual(snapshotFinding(null), null)
    assert.strictEqual(snapshotFinding(undefined), undefined)
  })

  it('guards nullish trace/callsites entries and falls back to fdef.loc / fdef._meta.nodehash in callstack', () => {
    const finding: any = {
      trace: [
        null,
        {
          node: {
            loc: { sourcefile: 'app.py', start: { line: 4, column: 2 }, end: { line: 4, column: 18 } },
            _meta: { nodehash: 'thash1' },
            parent: { cyclic: true },
          },
        },
      ],
      callstack: [
        {
          qid: 'pkg.handler',
          sid: 'handler',
          vtype: 'fclos',
          ast: {
            fdef: {
              loc: { sourcefile: 'app.py', start: { line: 1, column: 0 }, end: { line: 10, column: 0 } },
              _meta: { nodehash: 'fdef_hash_99' },
            },
          },
        },
      ],
      callsites: [
        undefined,
        {
          code: 'sink(x)',
          nodeHash: 'cs_hash_1',
          loc: { sourcefile: 'app.py', start: { line: 8, column: 4 }, end: { line: 8, column: 11 } },
        },
      ],
    }

    const snap = snapshotFinding(finding)
    assert.strictEqual(snap.trace[0], null)
    assert.strictEqual(snap.trace[1].node._meta.nodehash, 'thash1')
    assert.strictEqual(snap.trace[1].node.parent, undefined)
    assert.strictEqual(snap.callstack[0].ast.node.loc.sourcefile, 'app.py')
    assert.strictEqual(snap.callstack[0].ast.node._meta.nodehash, 'fdef_hash_99')
    assert.deepStrictEqual(snap.callsites[0], { code: undefined, nodeHash: undefined, loc: undefined })
    assert.strictEqual(snap.callsites[1].nodeHash, 'cs_hash_1')
  })

  it('serializes BigInt finding metadata to string in createFindingsCheckpointDocument', () => {
    const manager: any = {
      getFindings() {
        return {
          taintflow: [
            {
              ruleId: 'sql_injection',
              traceId: BigInt('9007199254740993'),
              counts: [BigInt(42)],
            },
          ],
        }
      },
    }
    const doc = createFindingsCheckpointDocument(manager, 'normal')
    assert.strictEqual(doc.status, 'complete')
    assert.strictEqual(doc.findings.taintflow[0].traceId, '9007199254740993')
    assert.deepStrictEqual(doc.findings.taintflow[0].counts, ['42'])
    assert.doesNotThrow(() => JSON.stringify(doc))
  })

  it('guards nullish getFindings() results and non-array strategy buckets in createFindingsCheckpointDocument', () => {
    const nullManager: any = {
      getFindings() {
        return null
      },
    }
    const doc1 = createFindingsCheckpointDocument(nullManager, 'timeout')
    assert.deepStrictEqual(doc1.findings, {})

    const malformedBucketManager: any = {
      getFindings() {
        return {
          brokenStrategy: null,
          validStrategy: [{ ruleId: 'r1' }],
        }
      },
    }
    const doc2 = createFindingsCheckpointDocument(malformedBucketManager, 'timeout')
    assert.deepStrictEqual(doc2.findings.brokenStrategy, [])
    assert.strictEqual(doc2.findings.validStrategy.length, 1)
  })
})
