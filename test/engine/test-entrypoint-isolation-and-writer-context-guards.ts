import assert from 'assert'
import { executeIsolatedEntryPoint } from '../../src/engine/analyzer/common/entrypoint/entrypoint-execution-isolation'
import {
  DataflowWriterContext,
  getCurrentWriterContext,
  SimpleLRU,
} from '../../src/engine/analyzer/common/dataflow-writer-context'

describe('executeIsolatedEntryPoint pcond snapshot guards and DataflowWriterContext SimpleLRU guards', () => {
  it('executes and restores cleanly when executionState omits pcond or callsites', () => {
    const partialState: any = {}
    let executed = false

    executeIsolatedEntryPoint(
      {
        analyzer: {},
        entryPoint: { functionName: 'ep' },
        metricStartTime: 0,
        findingsBefore: 0,
        executionState: partialState,
      },
      {
        language: 'javascript',
        classify: () => 'function',
        execute(ctx) {
          executed = true
          ;(ctx.executionState as any).pcond = ['mutated']
          ;(ctx.executionState as any).callsites = ['cs1']
        },
      }
    )

    assert.strictEqual(executed, true)
    assert.strictEqual('pcond' in partialState, false)
    assert.strictEqual('callsites' in partialState, false)
  })

  it('restores original pcond and callsites copies after adapter execution throws', () => {
    const state: any = { pcond: ['c0'], callsites: ['s0'] }
    assert.throws(() => {
      executeIsolatedEntryPoint(
        {
          analyzer: {},
          entryPoint: { functionName: 'ep2' },
          metricStartTime: 0,
          findingsBefore: 0,
          executionState: state,
        },
        {
          language: 'python',
          classify: () => 'function',
          execute(ctx) {
            ctx.executionState!.pcond.push('c1' as any)
            ctx.executionState!.callsites!.push('s1' as any)
            throw new Error('boom')
          },
        }
      )
    }, /boom/)

    assert.deepStrictEqual(state.pcond, ['c0'])
    assert.deepStrictEqual(state.callsites, ['s0'])
  })

  it('clamps non-positive or NaN capacities in SimpleLRU so size never exceeds 0', () => {
    const zeroLru = new SimpleLRU<string, number>(0)
    zeroLru.set('a', 1)
    assert.strictEqual(zeroLru.size, 0)
    assert.strictEqual(zeroLru.get('a'), undefined)

    const nanLru = new SimpleLRU<string, number>(Number.NaN)
    nanLru.set('b', 2)
    assert.strictEqual(nanLru.size, 0)
  })

  it('refreshes LRU recency for undefined values and returns undefined outside executor context', () => {
    const lru = new SimpleLRU<string, number | undefined>(2)
    lru.set('first', undefined)
    lru.set('second', 2)
    assert.strictEqual(lru.get('first'), undefined)
    lru.set('third', 3)

    assert.strictEqual(lru.size, 2)
    assert.strictEqual(lru.get('second'), undefined)
    assert.strictEqual(lru.get('third'), 3)

    const ctx = new DataflowWriterContext()
    assert.strictEqual(ctx.nodeIdCache.size, 0)
    assert.strictEqual(getCurrentWriterContext(), undefined)
  })
})
