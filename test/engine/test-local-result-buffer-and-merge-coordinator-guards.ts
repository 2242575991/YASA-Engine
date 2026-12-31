import assert from 'assert'
import {
  createEmptyLocalResultBuffer,
  InMemoryLocalResultBuffer,
} from '../../src/engine/analyzer/common/local-result-buffer'
import {
  mergeBufferToGlobal,
  registerDedupFunction,
} from '../../src/engine/analyzer/common/entrypoint/merge-coordinator'

describe('InMemoryLocalResultBuffer prototype-collision and merge-coordinator guards', () => {
  it('safely appends findings under Object.prototype strategy IDs (toString, constructor, valueOf)', () => {
    const buf = new InMemoryLocalResultBuffer()
    buf.append('toString', { id: 'f1' })
    buf.append('constructor', { id: 'f2' })
    buf.append('valueOf', { id: 'f3' })

    const findings = buf.getFindings()
    assert.deepStrictEqual(findings.toString, [{ id: 'f1' }])
    assert.deepStrictEqual(findings.constructor, [{ id: 'f2' }])
    assert.deepStrictEqual(findings.valueOf, [{ id: 'f3' }])
  })

  it('ignores empty strategyId or nullish/primitive finding inputs in append', () => {
    const buf = createEmptyLocalResultBuffer()
    buf.append('', { id: 'ignored' })
    buf.append('sarif', null as any)
    assert.deepStrictEqual(Object.keys(buf.getFindings()), [])
  })

  it('merges valid buckets with registered dedup functions and clears buffer afterward', () => {
    const buf = createEmptyLocalResultBuffer()
    const strategyId = 'unit-test-dedup-strategy'
    registerDedupFunction(strategyId, (_rm, finding) => finding.keep === true)

    buf.append(strategyId, { id: 'keep-1', keep: true })
    buf.append(strategyId, { id: 'drop-1', keep: false })

    const merged: Array<{ finding: Record<string, any>; strategy?: string }> = []
    const mockGlobal: any = {
      newFinding(finding: Record<string, any>, outputStrategyId?: string) {
        merged.push({ finding, strategy: outputStrategyId })
      },
    }

    mergeBufferToGlobal(buf, mockGlobal)
    assert.strictEqual(merged.length, 1)
    assert.strictEqual(merged[0].finding.id, 'keep-1')
    assert.strictEqual(merged[0].strategy, strategyId)
    assert.deepStrictEqual(Object.keys(buf.getFindings()), [])
  })

  it('guards nullish buffer, nullish globalResultManager, and non-array buckets in mergeBufferToGlobal', () => {
    assert.doesNotThrow(() => {
      mergeBufferToGlobal(null, null)
    })

    let cleared = false
    const customBuf: any = {
      getFindings: () => ({ brokenBucket: 'not-an-array', holes: [null, { id: 'valid' }] }),
      clear: () => {
        cleared = true
      },
    }
    const recorded: any[] = []
    mergeBufferToGlobal(customBuf, { newFinding: (f: any) => recorded.push(f) } as any)
    assert.strictEqual(recorded.length, 1)
    assert.strictEqual(recorded[0].id, 'valid')
    assert.strictEqual(cleared, true)
  })
})
