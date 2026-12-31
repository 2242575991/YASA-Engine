import type Unit from '../../../engine/analyzer/common/value/unit'

const IntroduceTaint = require('./source-util')
const completeEntryPoint = require('./entry-points-util')

function toUnitArray(input: unknown): Array<Unit> {
  if (Array.isArray(input)) {
    return input
  }
  if (input && typeof (input as any)[Symbol.iterator] === 'function') {
    return Array.from(input as Iterable<Unit>)
  }
  if (input && typeof input === 'object') {
    return Object.values(input as Record<string, Unit>)
  }
  return []
}

function buildSafeEntryPointDedupKey(fnVal: any): string | undefined {
  const loc = fnVal?.ast?.node?.loc
  if (!loc || typeof loc !== 'object') {
    return undefined
  }
  const sourcefile = typeof loc.sourcefile === 'string' ? loc.sourcefile : ''
  const sl = loc.start?.line ?? ''
  const sc = loc.start?.column ?? ''
  const el = loc.end?.line ?? ''
  const ec = loc.end?.column ?? ''
  const fnIdentity =
    (typeof fnVal?.qid === 'string' && fnVal.qid) ||
    (typeof fnVal?.sid === 'string' && fnVal.sid) ||
    (typeof fnVal?.ast?.node?.id?.name === 'string' && fnVal.ast.node.id.name) ||
    ''
  if (sourcefile || sl !== '' || sc !== '' || el !== '' || ec !== '') {
    return `${sourcefile}:${sl}:${sc}:${el}:${ec}#${fnIdentity}`
  }
  try {
    const seen = new WeakSet<object>()
    const rawLoc = JSON.stringify(loc, (_k, val) => {
      if (val && typeof val === 'object') {
        if (seen.has(val)) return '[Circular]'
        seen.add(val)
      }
      return val
    })
    return fnIdentity ? `${rawLoc}#${fnIdentity}` : rawLoc
  } catch (_e) {
    return fnIdentity || undefined
  }
}

/**
 * Flatten nested UnionValue wrappers while safely ignoring non-concrete/undefined branches
 * and guarding against cyclic union graphs.
 * @param list
 * @param visited
 */
export function flattenUnionValues(list: Array<Unit>, visited: Set<any> = new Set()): Array<Unit> {
  return toUnitArray(list)
    .filter((unit): unit is Unit => Boolean(unit && typeof unit === 'object'))
    .flatMap((unit: any) => {
      switch (unit.vtype) {
        case 'union': {
          if (visited.has(unit)) {
            return []
          }
          visited.add(unit)
          return flattenUnionValues(toUnitArray(unit.value), visited)
        }
        case 'fclos':
        case 'symbol':
        case 'object':
        case 'primitive':
          return [unit]
        case 'undefine':
        case 'uninitialized':
        case 'unknown':
        case 'BVT':
        case 'scope':
        case undefined:
        case null:
          return []
        default:
          return []
      }
    })
}

/**
 *
 * @param analyzer
 * @param state
 * @param processedRouteRegistry
 * @param entryPointUnitValue
 * @param source
 * @param taintKind
 */
export function processEntryPointAndTaintSource(
  analyzer: any,
  state: any,
  processedRouteRegistry: Set<string>,
  entryPointUnitValue: Unit,
  source: string,
  taintKind: string
) {
  if (!analyzer || typeof analyzer !== 'object') {
    return
  }
  if (!Array.isArray(analyzer.entryPoints)) {
    analyzer.entryPoints = []
  }
  flattenUnionValues([entryPointUnitValue])
    .filter((val) => val?.vtype === 'fclos')
    .forEach((entryPointFuncValue) => {
      const hash = buildSafeEntryPointDedupKey(entryPointFuncValue)
      if (hash && !processedRouteRegistry.has(hash)) {
        processedRouteRegistry.add(hash)
        IntroduceTaint.introduceFuncArgTaintBySelfCollection(entryPointFuncValue, state, analyzer, source, taintKind)
        const entryPoint = completeEntryPoint(entryPointFuncValue)
        analyzer.entryPoints.push(entryPoint)
      }
    })
}
