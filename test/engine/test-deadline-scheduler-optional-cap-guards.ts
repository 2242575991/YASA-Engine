import assert from 'assert'
import {
  countEligibleConcreteWork,
  createDeadlinePlan,
  formatBudgetMs,
} from '../../src/engine/analyzer/common/entrypoint/deadline-scheduler'

describe('deadline-scheduler optional configuredCapMs and NaN overload guards', () => {
  it('allocates fair-share budget when configuredCapMs is null or undefined instead of starving to null', () => {
    const now = 1000
    const plan = createDeadlinePlan(
      {
        outerDeadline: 2200,
        finalizationReserveMs: 100,
        exitReserveMs: 100,
      },
      () => now
    )
    assert.strictEqual(plan.analysisDeadline, 2000)

    const undefinedCap = plan.allocateAttempt(2, { configuredCapMs: undefined, now: 1000 })
    assert.ok(undefinedCap, 'expected fair-share budget when configuredCapMs is undefined')
    assert.strictEqual(undefinedCap!.allocationMs, 500)
    assert.strictEqual(undefinedCap!.deadline, 1500)
    assert.strictEqual(undefinedCap!.remainingAttempts, 2)

    const nullCap = plan.allocateAttempt(4, { configuredCapMs: null, now: 1000 })
    assert.ok(nullCap, 'expected fair-share budget when configuredCapMs is null')
    assert.strictEqual(nullCap!.allocationMs, 250)
    assert.strictEqual(nullCap!.deadline, 1250)
  })

  it('caps positive configuredCapMs and returns null when explicit numeric configuredCapMs <= 0 or NaN', () => {
    const plan = createDeadlinePlan(
      {
        outerDeadline: 2000,
        finalizationReserveMs: 0,
        exitReserveMs: 0,
      },
      () => 1000
    )

    const capped = plan.allocateAttempt(2, { configuredCapMs: 300, now: 1000 })
    assert.ok(capped)
    assert.strictEqual(capped!.allocationMs, 300)

    assert.strictEqual(plan.allocateAttempt(2, { configuredCapMs: 0, now: 1000 }), null)
    assert.strictEqual(plan.allocateAttempt(2, { configuredCapMs: -50, now: 1000 }), null)
    assert.strictEqual(plan.allocateAttempt(2, { configuredCapMs: Number.NaN, now: 1000 }), null)
    assert.strictEqual(plan.allocateAttempt(Number.NaN, { configuredCapMs: null, now: 1000 }), null)
  })

  it('ignores NaN and negative concreteOverloads in countEligibleConcreteWork', () => {
    const total = countEligibleConcreteWork([
      { value: 'a', supported: true, pruned: false, hasAst: true, concreteOverloads: 3 },
      { value: 'b', supported: true, pruned: false, hasAst: true, concreteOverloads: Number.NaN },
      { value: 'c', supported: true, pruned: false, hasAst: true, concreteOverloads: -2 },
      { value: 'd', supported: false, pruned: false, hasAst: true, concreteOverloads: 5 },
    ])
    assert.strictEqual(total, 3)
  })

  it('returns 0 for NaN or negative values in formatBudgetMs', () => {
    assert.strictEqual(formatBudgetMs(Number.NaN), 0)
    assert.strictEqual(formatBudgetMs(Number.POSITIVE_INFINITY), 0)
    assert.strictEqual(formatBudgetMs(-12.4), 0)
    assert.strictEqual(formatBudgetMs(124.6), 125)
  })
})
