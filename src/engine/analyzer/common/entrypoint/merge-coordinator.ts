// Merge Coordinator：EP 执行结束后将 LocalResultBuffer 中的 findings 合并到全局 ResultManager。
// 按 strategyId 分桶，对每个 finding 调用对应 OutputStrategy 的 isNewFinding 做跨 EP 去重，
// 通过的才写入全局 ResultManager。

import type { IResultManager } from '../result-manager'
import type { LocalResultBuffer, Finding } from '../local-result-buffer'

type IsNewFindingFn = (resultManager: IResultManager, finding: Finding) => boolean

// strategyId → isNewFinding 函数的注册表。
// Strategy 模块加载时通过 registerDedupFunction 注册；
// 当前 slice 为 no-op（executor scope 不被触发），registry 不会被查询。
const dedupRegistry = new Map<string, IsNewFindingFn>()

/**
 * 注册 strategyId 对应的 isNewFinding 去重函数。
 * 供各 OutputStrategy 模块加载时调用。
 */
export function registerDedupFunction(strategyId: string, fn: IsNewFindingFn): void {
  if (typeof strategyId !== 'string' || !strategyId || typeof fn !== 'function') return
  dedupRegistry.set(strategyId, fn)
}

/**
 * 将 LocalResultBuffer 中的 findings merge 到全局 ResultManager。
 * 按 strategyId 分桶，对每个 finding 调用已注册的 isNewFinding 做去重，
 * 通过的才写入全局。未注册 dedup 函数的 strategyId 直接写入。
 */
export function mergeBufferToGlobal(
  buffer: LocalResultBuffer | null | undefined,
  globalResultManager: IResultManager | null | undefined
): void {
  if (!buffer) return
  if (!globalResultManager || typeof globalResultManager.newFinding !== 'function') {
    buffer.clear?.()
    return
  }
  const allFindings = buffer.getFindings?.()
  if (!allFindings || typeof allFindings !== 'object') {
    buffer.clear?.()
    return
  }
  for (const strategyId of Object.keys(allFindings)) {
    const findings = allFindings[strategyId]
    if (!Array.isArray(findings) || findings.length === 0) continue

    const dedupFn = dedupRegistry.get(strategyId)
    for (const finding of findings) {
      if (!finding || typeof finding !== 'object') continue
      if (dedupFn) {
        if (!dedupFn(globalResultManager, finding)) continue
      }
      globalResultManager.newFinding(finding as Record<string, any>, strategyId)
    }
  }
  buffer.clear?.()
}
