import assert from 'assert'
import { createDeadlinePlan } from '../../src/engine/analyzer/common/entrypoint/deadline-scheduler'
import {
  runAllocatedAttempt,
  type AttemptRuntimeState,
} from '../../src/engine/analyzer/common/entrypoint/attempt-runner'
import {
  buildSpringConcreteWorklist,
  runSpringConcreteWorklist,
} from '../../src/engine/analyzer/java/spring/spring-entrypoint-scheduler'

describe('Spring entrypoint scheduler overload guards and attempt-runner allocate cleanup', () => {
  it('guards nullish entryPoints and non-array/sparse getOverloads in buildSpringConcreteWorklist', () => {
    const fdef: any = { type: 'FunctionDefinition' }
    const worklist = buildSpringConcreteWorklist({
      entryPoints: ['ep-null-overloads', 'ep-valid'],
      getSymbol: (ep) => ep,
      getOverloads: (sym) => (sym === 'ep-null-overloads' ? (null as any) : [null as any, fdef]),
      isSupported: () => true,
      mark: () => ({ skipped: false }),
      canPrune: () => false,
    })
    assert.strictEqual(worklist.length, 1)
    assert.strictEqual(worklist[0].entryPoint, 'ep-valid')
    assert.strictEqual(worklist[0].overload, fdef)

    assert.deepStrictEqual(
      buildSpringConcreteWorklist({
        entryPoints: null as any,
        getSymbol: () => undefined,
        getOverloads: () => [],
        isSupported: () => true,
        mark: () => ({ skipped: false }),
        canPrune: () => false,
      }),
      []
    )
  })

  it('restores entryPointDeadline, clock, and latch when options.allocate throws in runAllocatedAttempt', () => {
    const plan = createDeadlinePlan({ outerDeadline: 2000, finalizationReserveMs: 0, exitReserveMs: 0 }, () => 1000)
    const prevClock = () => 500
    const state: AttemptRuntimeState = {
      entryPointDeadline: 9999,
      entryPointClock: prevClock,
    }
    let endCalled = false

    assert.throws(() => {
      runAllocatedAttempt({
        plan,
        remainingAttempts: 1,
        configuredCapMs: 500,
        state,
        clock: () => 1000,
        allocate() {
          throw new Error('allocate-failed')
        },
        execute() {},
        enqueueTimeout() {},
        overload: 'ov',
        entryPoint: 'ep',
        onAttemptEnd() {
          endCalled = true
        },
      })
    }, /allocate-failed/)

    assert.strictEqual(endCalled, false)
    assert.strictEqual(state.entryPointDeadline, 9999)
    assert.strictEqual(state.entryPointClock, prevClock)
    assert.strictEqual(state.entryPointTimeoutLatch, undefined)
  })

  it('restores state even when onAttemptEnd throws in finally', () => {
    const plan = createDeadlinePlan({ outerDeadline: 2000, finalizationReserveMs: 0, exitReserveMs: 0 }, () => 1000)
    const state: AttemptRuntimeState = {}

    assert.throws(() => {
      runAllocatedAttempt({
        plan,
        remainingAttempts: 1,
        configuredCapMs: 400,
        state,
        clock: () => 1000,
        execute() {},
        enqueueTimeout() {},
        overload: 'ov',
        entryPoint: 'ep',
        onAttemptEnd() {
          throw new Error('end-hook-failed')
        },
      })
    }, /end-hook-failed/)

    assert.strictEqual('entryPointDeadline' in state, false)
    assert.strictEqual('entryPointClock' in state, false)
    assert.strictEqual('entryPointTimeoutLatch' in state, false)
  })

  it('prepares and passes concrete args cleanly in runSpringConcreteWorklist', () => {
    const plan = createDeadlinePlan({ outerDeadline: 2000, finalizationReserveMs: 0, exitReserveMs: 0 }, () => 1000)
    const state: AttemptRuntimeState = {}
    const observed: Array<{ args: string[]; epIndex: number; epTotal: number }> = []

    const res = runSpringConcreteWorklist({
      plan,
      worklist: [{ entryPoint: 'ctrl.index', overload: { type: 'FunctionDefinition' } as any }],
      state,
      clock: () => 1000,
      quickCapMs: 500,
      getArgs: (item) => [item.entryPoint],
      execute: (_item, args, progress) => {
        observed.push({ args, ...progress })
      },
      enqueueTimeout: () => {},
    })

    assert.strictEqual(res.length, 1)
    assert.strictEqual(res[0].allocated, true)
    assert.deepStrictEqual(observed, [{ args: ['ctrl.index'], epIndex: 1, epTotal: 1 }])
  })
})
