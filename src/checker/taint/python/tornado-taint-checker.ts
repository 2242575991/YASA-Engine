import { getLegacyArgValues } from '../../../engine/analyzer/common/call-args'

const { PythonTaintAbstractChecker } = require('./python-taint-abstract-checker')
const Config = require('../../../config')
const completeEntryPoint = require('../common-kit/entry-points-util')
const { markTaintSource } = require('../common-kit/source-util')
const {
  isTornadoCall,
  isTornadoFrameworkCall,
  tornadoSourceAPIs,
  isPreparedBodyRead,
  isRequestAttributeAccess,
  registerTornadoHandlerApplication,
  resetTornadoHandlerApplications,
} = require('./tornado-util')
const { extractRelativePath } = require('../../../util/file-util')

// Metadata storage
const tornadoRoutesMap = new WeakMap<any, any>()
const tornadoRouteMap = new WeakMap<any, any>()

type TornadoRouteValue = {
  vtype?: string
  value?: unknown
  ast?: {
    node?: { type?: string; value?: unknown }
    cdef?: { type?: string }
  }
}

type TornadoRouteCollection = {
  [key: string]: unknown
  [index: number]: unknown
}

function isTornadoRouteValue(value: unknown): value is TornadoRouteValue & object {
  return typeof value === 'object' && value !== null
}

function isTornadoRouteCollection(value: unknown): value is TornadoRouteCollection {
  return typeof value === 'object' && value !== null
}

function getTornadoRoutePath(value: unknown): unknown {
  if (!isTornadoRouteValue(value)) return undefined
  return value.value ?? value.ast?.node?.value
}

/**
 * Tornado Taint Checker - Simplified
 */
class TornadoTaintChecker extends PythonTaintAbstractChecker {
  /**
   *
   * @param resultManager
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_python_tornado_input')
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any): void {
    resetTornadoHandlerApplications()
    this.addSourceTagForcheckerRuleConfigContent('PYTHON_INPUT', this.checkerRuleConfigContent)
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any): void {
    super.triggerAtFunctionCallBefore(analyzer, scope, node, state, info)
    const { fclos, callInfo } = info
    const argvalues = getLegacyArgValues(callInfo)
    if (Config.entryPointMode === 'ONLY_CUSTOM' || !fclos || !argvalues) return
    const isApp = isTornadoCall(node, 'Application')
    const isRouter = isTornadoCall(node, 'RuleRouter')
    const isAdd = isTornadoCall(node, 'add_handlers')
    if (isApp || isRouter || isAdd) {
      let routes: any = null
      if (isApp || isRouter) {
        const isInit = ['__init__', '_CTOR_'].includes(node.callee?.property?.name || node.callee?.name)
        routes = (isInit && argvalues[1]) || argvalues[0]
      } else {
        routes = argvalues[1] // isAdd case
      }
      if (routes) {
        this.registerRoutesFromValue(analyzer, scope, state, routes)
      }
    }
  }

  /**
   * Register routes from a collection value (List/Dict/Union/Single Symbol)
   * @param analyzer
   * @param scope
   * @param state
   * @param val
   */
  private registerRoutesFromValue(analyzer: any, scope: any, state: any, val: any, visited: Set<any> = new Set()) {
    if (!val || typeof val !== 'object' || visited.has(val)) return
    visited.add(val)
    // 1. Handle recording optimization (tornadoRoute)
    if (tornadoRouteMap.has(val)) {
      const handler = tornadoRouteMap.get(val)
      if (handler) {
        this.finishRoute(analyzer, scope, state, handler, visited)
        return
      }
    }
    // 2. Handle Union (either union of handler classes or flattened tuple)
    if (val.vtype === 'union') {
      const container = Array.isArray(val.value)
        ? val.value
        : val.value instanceof Set
          ? Array.from(val.value)
          : val.value && typeof val.value === 'object'
            ? Object.values(val.value)
            : []
      for (const v of container) {
        this.registerRoutesFromValue(analyzer, scope, state, v, visited)
      }
      return
    }
    // 3. Handle raw tuple (path, handler)
    if (val.value && typeof val.value === 'object') {
      const handler = val.value['1']
      if (handler) {
        const pathArg = val.value['0']
        const path = pathArg?.value || pathArg?.ast?.node?.value
        if (typeof path === 'string') {
          this.finishRoute(analyzer, scope, state, handler, visited)
          return
        }
      }
    }
    // 4. Handle direct class/symbol/fclos (likely a result of recursion or flattened tuple)
    if (
      val.vtype === 'class' ||
      val.vtype === 'symbol' ||
      val.vtype === 'fclos' ||
      val.ast?.node?.type === 'ClassDefinition'
    ) {
      this.finishRoute(analyzer, scope, state, val, visited)
      return
    }
    // 5. Handle Collections (List/Object with numeric keys)
    const isObject = (val.vtype === 'object' || !val.vtype) && val.value
    if (isObject) {
      const items = Array.isArray(val.value) ? val.value : Object.values(val.value)
      const isLikelyCollection = Array.isArray(val.value) || Object.keys(val.value).some((k) => /^\d+$/.test(k))
      if (isLikelyCollection) {
        items.forEach((item: any) => this.registerRoutesFromValue(analyzer, scope, state, item, visited))
      }
    }
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param state
   * @param h
   */
  private finishRoute(analyzer: any, scope: any, state: any, h: any, visited: Set<any> = new Set()) {
    if (!h || typeof h !== 'object') return
    if (h.vtype === 'union') {
      if (visited.has(h)) return
      visited.add(h)
      const branches = Array.isArray(h.value)
        ? h.value
        : h.value instanceof Set
          ? Array.from(h.value)
          : h.value && typeof h.value === 'object'
            ? Object.values(h.value)
            : []
      for (const branch of branches) {
        this.finishRoute(analyzer, scope, state, branch, visited)
      }
      return
    }
    // 1. Check for recorded nested routes (Application/Router instances)
    const innerRoutes = tornadoRoutesMap.get(h) || (h.value && tornadoRoutesMap.get(h.value))
    if (innerRoutes) {
      this.registerRoutesFromValue(analyzer, scope, state, innerRoutes, visited)
      return
    }
    // 2. Handle Class Definition (Handler classes)
    let cls = h
    if (cls.vtype !== 'class' && cls.ast?.node?.type === 'ClassDefinition') {
      try {
        cls = analyzer?.processInstruction?.(scope, cls.ast.node, state) || this.buildClassSymbol(cls.ast.node)
      } catch (e) {
        cls = this.buildClassSymbol(cls.ast.node)
      }
    } else if (cls.vtype === 'symbol' && cls.ast?.cdef) {
      // If it's an instance symbol, get its class definition
      cls = cls.ast.cdef.type === 'ClassDefinition' ? this.buildClassSymbol(cls.ast.cdef) : cls.ast.cdef
    }
    if (cls && (cls.vtype === 'class' || cls.vtype === 'symbol')) {
      this.registerEntryPoints(analyzer, cls)
    }
  }

  /**
   *
   * @param analyzer
   * @param cls
   */
  private registerEntryPoints(analyzer: any, cls: any) {
    const methods = new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'options'])
    const LOCAL_DEF_PREFIX = '<localDef_'
    if (analyzer && !Array.isArray(analyzer.entryPoints)) {
      analyzer.entryPoints = []
    }
    if (!this.sourceScope || typeof this.sourceScope !== 'object') {
      this.sourceScope = { complete: false, value: [] }
    } else if (!Array.isArray(this.sourceScope.value)) {
      this.sourceScope.value = []
    }
    // 在 cls.value 或 cls.value.value 中查找方法（Python 类结构，优先选择 <localDef_xxx> 子类覆盖方法）
    const classValue = cls.value?.value || cls.value || {}
    if (!classValue || typeof classValue !== 'object') return
    Object.entries(classValue).forEach(([name, fclos]: [string, any]) => {
      if (!fclos || typeof fclos !== 'object') return
      const isLocalDef = name.startsWith(LOCAL_DEF_PREFIX) && name.endsWith('>')
      const baseName = isLocalDef ? name.slice(LOCAL_DEF_PREFIX.length, -1) : name
      if (!methods.has(baseName)) return
      if (!isLocalDef && classValue[`${LOCAL_DEF_PREFIX}${baseName}>`]?.vtype === 'fclos') {
        return
      }
      const ep = completeEntryPoint(fclos)
      if (ep) {
        ep.funcReceiverType = cls.ast?.node?.id?.name || cls.ast?.id?.name || cls.sid || 'Unknown'
        // Tornado handler 方法被自定义装饰器包裹时，引擎 executeCallWithDecorators 执行 wrapper
        // 而非原始方法体，导致 self.request.body 等 source 从未触发。
        // 标记 skipDecorators 让入口点执行时直接跳过装饰器。
        if (fclos.decorators?.length > 0) {
          ep.skipDecorators = true
        }
        if (Array.isArray(analyzer?.entryPoints)) {
          const isDuplicate = analyzer.entryPoints.some(
            (existing: any) =>
              existing.functionName === ep.functionName &&
              existing.filePath === ep.filePath &&
              existing.funcReceiverType === ep.funcReceiverType
          )
          if (!isDuplicate) {
            analyzer.entryPoints.push(ep)
          }
        }
        const actualParams = (fclos.ast?.fdef?.parameters ||
          fclos.ast?.node?.parameters ||
          fclos.fdef?.parameters ||
          []) as any[]
        if (!Array.isArray(actualParams)) return
        actualParams.forEach((p: any) => {
          const pName = p?.id?.name || p?.name
          if (typeof pName !== 'string' || !pName || pName === 'self') return
          const scopeFile = extractRelativePath(
            fclos?.ast?.fdef?.loc?.sourcefile || fclos?.ast?.node?.loc?.sourcefile || ep.filePath,
            Config.maindir
          )
          const locStart = p?.loc?.start?.line
          const locEnd = p?.loc?.end?.line
          const alreadyAdded = this.sourceScope.value.some(
            (s: any) =>
              s?.path === pName &&
              s?.scopeFile === scopeFile &&
              s?.scopeFunc === ep.functionName &&
              s?.locStart === locStart &&
              s?.locEnd === locEnd
          )
          if (!alreadyAdded) {
            this.sourceScope.value.push({
              path: pName,
              kind: 'PYTHON_INPUT',
              scopeFile,
              scopeFunc: ep.functionName,
              locStart,
              locEnd,
            })
          }
        })
      }
    })
  }

  /**
   *
   * @param node
   */
  private buildClassSymbol(node: any) {
    const value: any = {}
    node?.body?.forEach((m: any) => {
      if (m?.type === 'FunctionDefinition') {
        const name = m.id?.name || m.name?.name
        if (name) {
          value[name] = {
            vtype: 'fclos',
            fdef: m,
            ast: { node: m, fdef: m },
          }
        }
      }
    })
    return { vtype: 'class', value, ast: { node, cdef: node } }
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    super.triggerAtFunctionCallAfter(analyzer, scope, node, state, info)
    const { fclos, ret, callInfo } = info
    const argvalues = getLegacyArgValues(callInfo)
    if (Config.entryPointMode === 'ONLY_CUSTOM' || !fclos || !ret) return
    const name = node.callee?.property?.name || node.callee?.name
    // 1. Record route info for Rule, URLSpec, url (Recording phase)
    const isRuleCall = isTornadoCall(node, 'Rule') || isTornadoCall(node, 'URLSpec') || name === 'url'
    if (isRuleCall && argvalues && argvalues.length >= 2) {
      const handler = argvalues[1]
      tornadoRouteMap.set(ret, handler)
    }
    // 2. Record internal routes for Application/RuleRouter instances
    const isInit = ['__init__', '_CTOR_'].includes(name)
    if (isInit && argvalues && argvalues.length >= 2) {
      const self = argvalues[0]
      const routes = argvalues[1]
      // Heuristic: if routes looks like a list/tuple of routes
      const isRouteList =
        routes && (routes.vtype === 'object' || routes.vtype === 'symbol' || Array.isArray(routes.value))
      if (isRouteList && self) {
        tornadoRoutesMap.set(self, routes)
      }
    }
    const isApp = isTornadoCall(node, 'Application')
    const isRouter = isTornadoCall(node, 'RuleRouter')
    if (!isInit && (isApp || isRouter)) {
      const routes = argvalues[0]
      tornadoRoutesMap.set(ret, routes)
      if (routes && isTornadoFrameworkCall(node, 'Application', fclos)) {
        this.registerHandlerApplications(routes, ret)
      }
    }
    if (tornadoSourceAPIs.has(name)) {
      markTaintSource(ret, { path: node, kind: 'PYTHON_INPUT' })
    }
    // 反序列化函数透传：orjson.loads / json.loads 等不改变数据的用户输入性质，
    // 若参数已携带 PYTHON_INPUT tag，返回值也应标记
    if (name === 'loads' || name === 'load') {
      const argsHasInput =
        Array.isArray(argvalues) &&
        argvalues.some((v: { taint?: { containsTag: (tag: string) => boolean } }) =>
          v?.taint?.containsTag('PYTHON_INPUT')
        )
      if (argsHasInput) {
        markTaintSource(ret, { path: node, kind: 'PYTHON_INPUT' })
      }
    }
  }

  private registerHandlerApplications(routes: unknown, application: unknown): void {
    const handlers = new Set<object>()
    this.collectRouteHandlers(routes, handlers)
    for (const handler of handlers) {
      registerTornadoHandlerApplication(handler, application)
    }
  }

  private collectRouteHandlers(value: unknown, handlers: Set<object>, visited: Set<object> = new Set()): void {
    if (!isTornadoRouteValue(value) || visited.has(value)) return
    visited.add(value)
    if (tornadoRouteMap.has(value)) {
      this.collectRouteHandlers(tornadoRouteMap.get(value), handlers, visited)
      return
    }
    if (value.vtype === 'union' && Array.isArray(value.value)) {
      for (const item of value.value) this.collectRouteHandlers(item, handlers, visited)
      return
    }
    if (isTornadoRouteCollection(value.value)) {
      const tupleHandler = value.value[1]
      const routePath = getTornadoRoutePath(value.value[0])
      if (typeof routePath === 'string' && tupleHandler) {
        this.collectRouteHandlers(tupleHandler, handlers, visited)
        return
      }
      const items = Array.isArray(value.value) ? value.value : Object.values(value.value)
      const isCollection = Array.isArray(value.value) || Object.keys(value.value).some((key) => /^\d+$/.test(key))
      if (isCollection) {
        for (const item of items) this.collectRouteHandlers(item, handlers, visited)
        return
      }
    }
    if (
      value.vtype === 'class' ||
      value.ast?.node?.type === 'ClassDefinition' ||
      value.ast?.cdef?.type === 'ClassDefinition'
    ) {
      handlers.add(value)
    }
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (!info?.res) return
    if (isRequestAttributeAccess(node)) {
      markTaintSource(info.res, { path: node, kind: 'PYTHON_INPUT' })
    }
    if (isPreparedBodyRead(node)) {
      markTaintSource(info.res, { path: node, kind: 'PYTHON_INPUT' })
    }
  }
}

module.exports = TornadoTaintChecker
