# Deadline Scheduler Optional Per-Attempt Cap & NaN Overload Guards

## Background

`DeadlinePlan.allocateAttempt(remainingAttempts, attemptOptions)` accepts `AttemptBudgetOptions.configuredCapMs: number | null | undefined` so callers such as `AttemptRunnerOptions` can omit a per-attempt cap when only the outer entry-point deadline applies. Previously, `nonNegative(attemptOptions.configuredCapMs ?? 0)` collapsed `null` and `undefined` to `0`, causing `Math.min(0, fairShare, remainingUsable)` to evaluate to `0` and `allocateAttempt` to return `null` even when sufficient analysis budget remained.

In addition, `countEligibleConcreteWork` and `formatBudgetMs` propagated `NaN` when `concreteOverloads` or a budget duration was non-finite.

## Changes

1. **`createDeadlinePlan().allocateAttempt`**:
   - Treats `configuredCapMs == null` (`null` or `undefined`) as uncapped per-attempt, computing `Math.min(fairShare, remainingUsable)`.
   - Preserves strict rejection (`null`) when an explicit numeric `configuredCapMs <= 0` or `NaN` is passed, or when `remainingAttempts` / `now` is non-finite.
2. **`countEligibleConcreteWork` & `formatBudgetMs`**:
   - Clamps non-finite `concreteOverloads` and non-finite budget durations to `0`.
