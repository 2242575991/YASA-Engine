const completeEntryPoint = require('../common-kit/entry-points-util')
const config = require('../../../config')
const Checker = require('../../common/checker')

const processedBuiltInRegistry = new Set<string>()
const builtInObjectList = ['github.com/urfave/cli.NewApp()']
const urfaveObjectQidPattern =
  /github\.com\/urfave\/cli(?:\/v\d+)?\.(?:NewApp\(\)|App(?:<instance_.*?>|\b)|Command(?:<instance_.*?>|\b))/
const builtInPropertyList = ['Action', 'Before', 'After']

function unwrapUrfaveActionClosures(rawVal: any): any[] {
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

function buildUrfaveActionDedupKey(node: any, fnVal: any): string | null {
  const astNode = fnVal?.ast?.node || fnVal?.ast?.fdef
  const loc = node?.right?.loc || astNode?.loc
  const identity =
    (typeof fnVal?.qid === 'string' && fnVal.qid) ||
    (typeof fnVal?.sid === 'string' && fnVal.sid) ||
    (typeof astNode?.id?.name === 'string' && astNode.id.name) ||
    ''
  if (!loc && !identity) return null
  const file = typeof loc?.sourcefile === 'string' ? loc.sourcefile : ''
  const sl = loc?.start?.line ?? ''
  const sc = loc?.start?.column ?? ''
  const el = loc?.end?.line ?? ''
  const ec = loc?.end?.column ?? ''
  return `${file}:${sl}:${sc}:${el}:${ec}|${identity}`
}

/**
 * urfave.cli bulitIn checker
 * 为第三方库方法urfave.cli做建模，添加entryPoints
 */
class urfaveCliChecker extends Checker {
  /**
   * constructor
   * @param resultManager
   */
  constructor(resultManager: any) {
    super(resultManager, 'urfave-cli-builtIn')
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtAssignment(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (!info || !analyzer) return
    const { lvalue, rvalue } = info
    if (config.entryPointMode === 'ONLY_CUSTOM') return // 不路由自采集
    if (!lvalue || !rvalue) return
    const { object, property } = lvalue
    if (!object || !property) return
    const objQid = typeof object.qid === 'string' ? object.qid : ''
    const propName = typeof property.name === 'string' ? property.name : ''
    const isUrfaveTarget = builtInObjectList.includes(objQid) || urfaveObjectQidPattern.test(objQid)
    if (!isUrfaveTarget || !builtInPropertyList.includes(propName)) return
    const candidates = unwrapUrfaveActionClosures(rvalue)
    if (candidates.length === 0) return
    if (!Array.isArray(analyzer.entryPoints)) {
      analyzer.entryPoints = []
    }
    for (const fnVal of candidates) {
      const hash = buildUrfaveActionDedupKey(node, fnVal)
      if (!hash || processedBuiltInRegistry.has(hash)) continue
      processedBuiltInRegistry.add(hash)
      const ep = completeEntryPoint(fnVal, true)
      if (ep) {
        analyzer.entryPoints.push(ep)
      }
    }
  }

  triggerAtSymbolInterpretOfEntryPointAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (info?.entryPoint?.functionName === 'main') {
      processedBuiltInRegistry.clear()
    }
  }
}

export = urfaveCliChecker
