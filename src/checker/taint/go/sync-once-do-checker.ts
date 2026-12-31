import { getLegacyArgValues, type CallInfo } from '../../../engine/analyzer/common/call-args'

const Checker = require('../../common/checker')

const done: Set<string> = new Set()
const syncOnceDoQidRegex: RegExp = /sync\.Once(?:<instance_.*?>)?\.Do$/

function unwrapOnceClosures(rawVal: any): any[] {
  const out: any[] = []
  const visited = new Set<any>()
  const visit = (item: any): void => {
    if (!item || typeof item !== 'object') return
    if (visited.has(item)) return
    visited.add(item)
    if (item.vtype === 'fclos') {
      out.push(item)
      return
    }
    if (item.vtype === 'union') {
      const container = item.value
      if (Array.isArray(container) || container instanceof Set) {
        for (const sub of container) visit(sub)
      } else if (container && typeof container === 'object') {
        for (const sub of Object.values(container)) visit(sub)
      }
    }
  }
  visit(rawVal)
  return out
}

function buildSyncOnceDedupKey(node: any, fClos: any): string | null {
  const callLoc = node?.loc
  const fnNode = fClos?.ast?.node || fClos?.ast?.fdef
  const fnLoc = fnNode?.loc
  const identity =
    (typeof fClos?.qid === 'string' && fClos.qid) ||
    (typeof fClos?.sid === 'string' && fClos.sid) ||
    (typeof fnNode?.id?.name === 'string' && fnNode.id.name) ||
    ''
  const loc = callLoc || fnLoc
  if (!loc && !identity) return null
  const file = typeof loc?.sourcefile === 'string' ? loc.sourcefile : ''
  const sl = loc?.start?.line ?? ''
  const sc = loc?.start?.column ?? ''
  const el = loc?.end?.line ?? ''
  const ec = loc?.end?.column ?? ''
  return `${file}:${sl}:${sc}:${el}:${ec}|${identity}`
}

interface TriggerInfo {
  fclos: any
  callInfo: CallInfo | undefined
  [key: string]: any
}

/**
 * sync.Once.Do bulitIn checker
 * 为Go内置库方法sync.Once.Do做建模，执行且只执行一次传给Do方法的funcDef
 */
class syncOnceDoChecker extends Checker {
  /**
   * constructor
   * @param resultManager
   */
  constructor(resultManager: any) {
    super(resultManager, 'sync.Once.Do-builtIn')
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: TriggerInfo): void {
    if (!info || !analyzer || typeof analyzer.processAndCallFuncDef !== 'function') return
    const { fclos, callInfo } = info
    if (typeof fclos?.qid !== 'string' || !syncOnceDoQidRegex.test(fclos.qid)) return
    const argvalues = getLegacyArgValues(callInfo)
    if (!Array.isArray(argvalues) || argvalues.length !== 1) return
    const closures = unwrapOnceClosures(argvalues[0])
    if (closures.length === 0) return

    const fDef = Array.isArray(node?.arguments) ? node.arguments[0] : undefined
    for (const fClos of closures) {
      const hash = buildSyncOnceDedupKey(node, fClos)
      if (!hash || done.has(hash)) continue
      done.add(hash)
      analyzer.processAndCallFuncDef(scope, fDef || fClos?.ast?.fdef || fClos?.ast?.node, fClos, state)
    }
  }

  triggerAtSymbolInterpretOfEntryPointAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (info?.entryPoint?.functionName === 'main') {
      done.clear()
    }
  }
}

module.exports = syncOnceDoChecker
