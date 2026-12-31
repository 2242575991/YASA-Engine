import { getLegacyArgValues } from '../../../engine/analyzer/common/call-args'

const config = require('../../../config')

const RouteRegistryProperty = ['Filter', 'To', 'If']
const RouteRegistryObject = [
  /github\.com\/emicklei\/go-restful\/v3\.(?:WebService|RouteBuilder)(?:<instance_.*?>|\b)/,
  /github\.com\/emicklei\/go-restful\.(?:WebService|RouteBuilder)(?:<instance_.*?>|\b)/,
]
const IntroduceTaint = require('../common-kit/source-util')
const Checker = require('../../common/checker')
const completeEntryPoint = require('../common-kit/entry-points-util')

const processedRouteRegistry = new Set<string>()

function unwrapRestfulHandlerCandidates(rawVal: any): any[] {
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

function buildRestfulHandlerDedupKey(fnVal: any): string | null {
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
 *
 */
class RestfulEntrypointCollectChecker extends Checker {
  /**
   *
   * @param resultManager
   */
  constructor(resultManager: any) {
    super(resultManager, 'go-restful-entryPoints-collect-checker')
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
   *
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
    if (config.entryPointMode === 'ONLY_CUSTOM') return
    if (!(calleeFClos && calleeFClos.object && calleeFClos.property)) return
    const { object, property } = calleeFClos
    if (typeof object.qid !== 'string' || !object.qid || typeof property.name !== 'string' || !property.name) return
    const objectQid = object.qid
    const propertyName = property.name
    if (RouteRegistryObject.some((prefix) => prefix.test(objectQid)) && RouteRegistryProperty.includes(propertyName)) {
      if (!Array.isArray(argValues) || argValues.length < 1) return
      const candidates = unwrapRestfulHandlerCandidates(argValues[0])
      if (candidates.length === 0) return
      if (!Array.isArray(analyzer.entryPoints)) {
        analyzer.entryPoints = []
      }
      for (const candidate of candidates) {
        const hash = buildRestfulHandlerDedupKey(candidate)
        if (hash && !processedRouteRegistry.has(hash)) {
          processedRouteRegistry.add(hash)
          IntroduceTaint.introduceFuncArgTaintBySelfCollection(candidate, state, analyzer, '0', 'GO_INPUT')
          const entryPoint = completeEntryPoint(candidate)
          if (entryPoint) {
            analyzer.entryPoints.push(entryPoint)
          }
        }
      }
    }
  }
}

module.exports = RestfulEntrypointCollectChecker
