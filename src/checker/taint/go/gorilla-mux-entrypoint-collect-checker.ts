import { getLegacyArgValues } from '../../../engine/analyzer/common/call-args'

const completeEntryPoint = require('../common-kit/entry-points-util')
const Config = require('../../../config')

const RouteRegistryProperty = ['HandleFunc', 'HandlerFunc', 'Handle', 'Handler']
const RouteRegistryObject = ['<global>.packageManager.github.com/gorilla/mux.NewRouter()']
const RouteRegistryPattern = /github\.com\/gorilla\/mux\.(?:NewRouter\(\)|Router\b|Route\b)/
const IntroduceTaint = require('../common-kit/source-util')
const Checker = require('../../common/checker')

const processedRouteRegistry = new Set<string>()

function unwrapMuxHandlerCandidates(rawValues: any): any[] {
  if (!Array.isArray(rawValues)) return []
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
  for (const v of rawValues) visit(v)
  return out
}

function buildMuxHandlerDedupKey(fnVal: any): string | null {
  const node = fnVal?.ast?.node || fnVal?.ast?.fdef
  const loc = node?.loc
  if (!loc) return null
  const file = typeof loc.sourcefile === 'string' ? loc.sourcefile : ''
  const sl = loc.start?.line ?? ''
  const sc = loc.start?.column ?? ''
  const el = loc.end?.line ?? ''
  const ec = loc.end?.column ?? ''
  const identity =
    (typeof fnVal?.qid === 'string' && fnVal.qid) ||
    (typeof fnVal?.sid === 'string' && fnVal.sid) ||
    (typeof node?.id?.name === 'string' && node.id.name) ||
    ''
  return `${file}:${sl}:${sc}:${el}:${ec}|${identity}`
}

/**
 * Mux entryPoint采集以及框架source添加
 * checker
 */
class MuxEntryPointCollectChecker extends Checker {
  /**
   * constructor
   * @param resultManager
   */
  constructor(resultManager: any) {
    super(resultManager, 'gorilla-mux-entrypoint-collect-checker')
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (!info) return
    const { fclos, callInfo } = info
    const argvalues = getLegacyArgValues(callInfo)
    this.collectRouteRegistry(node, fclos, argvalues, scope, info)
  }

  /**
   * 每次运行完main后清空hash
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtSymbolInterpretOfEntryPointAfter(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (info?.entryPoint?.functionName === 'main') processedRouteRegistry.clear()
  }

  /**
   *
   * @param callExpNode
   * @param calleeFClos
   * @param argValues
   * @param scope
   * @param info
   */
  collectRouteRegistry(callExpNode: any, calleeFClos: any, argValues: any, scope: any, info: any) {
    if (!info) return
    const { analyzer, state } = info
    if (!analyzer) return
    if (Config.entryPointMode === 'ONLY_CUSTOM') return // 不路由自采集
    if (!(calleeFClos && calleeFClos.object && calleeFClos.property)) return
    const { object, property } = calleeFClos
    if (typeof object.qid !== 'string' || !object.qid || typeof property.name !== 'string' || !property.name) return
    const objectQid = object.qid
    const propertyName = property.name
    const isMuxRouterOrRoute =
      RouteRegistryObject.some((muxPrefix: string) => objectQid.startsWith(muxPrefix)) ||
      RouteRegistryPattern.test(objectQid)
    if (isMuxRouterOrRoute && RouteRegistryProperty.includes(propertyName)) {
      const candidates = unwrapMuxHandlerCandidates(argValues)
      if (candidates.length === 0) return
      if (!Array.isArray(analyzer.entryPoints)) {
        analyzer.entryPoints = []
      }
      for (const arg of candidates) {
        const hash = buildMuxHandlerDedupKey(arg)
        if (hash && !processedRouteRegistry.has(hash)) {
          processedRouteRegistry.add(hash)
          IntroduceTaint.introduceFuncArgTaintBySelfCollection(arg, state, analyzer, '1:', 'GO_INPUT')
          const entryPoint = completeEntryPoint(arg)
          if (entryPoint) {
            analyzer.entryPoints.push(entryPoint)
          }
        }
      }
    }
  }
}

module.exports = MuxEntryPointCollectChecker
