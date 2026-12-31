const _ = require('lodash')
const AstUtil = require('../../../../../util/ast-util')
const completeEntryPoint = require('../../../../../checker/taint/common-kit/entry-points-util')

export {}

const RouteRegistryProperty = ['POST', 'GET', 'DELETE', 'PUT', 'PATCH', 'HEAD', 'OPTIONS', 'Any', 'Handle', 'Use']

const RouteRegistryObject = [
  '<global>.packageManager.github.com/gin-gonic/gin.Default()',
  '<global>.packageManager.github.com/gin-gonic/gin.New()',
]

const processedRouteRegistry = new Set()

const defaultGinTaintSource = ['Params', 'Accepted', 'Request', 'BindQuery']

const defaultGinFuncCallArgTaintSource = [
  'BindJSON',
  'BindYAML',
  'BindXML',
  'BindUri',
  'MustBindWith',
  'Bind',
  'BindHeader',
  'BindWith',
  'BindQuery',
  'ShouldBind',
  'ShouldBindBodyWith',
  'ShouldBindJSON',
  'ShouldBindUri',
  'ShouldBindHeader',
  'ShouldBindWith',
  'ShouldBindQuery',
  'ShouldBindXML',
  'ShouldBindYAML',
]

const defaultFuncCallReturnValueTaintSource = [
  'FullPath',
  'GetHeader',
  'QueryArray',
  'Query',
  'PostFormArray',
  'PostForm',
  'Param',
  'GetStringSlice',
  'GetString',
  'GetRawData',
  'ClientIP',
  'ContentType',
  'Cookie',
  'GetQueryArray',
  'GetQuery',
  'GetPostFormArray',
  'GetPostForm',
  'DefaultPostForm',
  'DefaultQuery',
  'GetPostFormMap',
  'GetQueryMap',
  'GetStringMap',
  'GetStringMapString',
  'GetStringMapStringSlice',
  'PostFormMap',
  'QueryMap',
]
const GinType = '*gin.Context'

/**
 * get default gin entryPoints and source
 * @param packageManager
 */
function getGinEntryPointAndSource(packageManager: any) {
  void packageManager
  const TaintSource: any[] = []
  const FuncCallArgTaintSource: any[] = []
  const FuncCallReturnValueTaintSource: any[] = []

  for (const taintSource of defaultGinTaintSource) {
    TaintSource.push({
      className: GinType,
      introPoint: 4,
      kind: 'GO_INPUT',
      path: taintSource,
      scopeFile: 'all',
      scopeFunc: 'all',
    })
  }
  for (const funcCallArg of defaultGinFuncCallArgTaintSource) {
    FuncCallArgTaintSource.push({
      args: [0],
      calleeType: GinType,
      introPoint: 4,
      kind: 'GO_INPUT',
      fsig: funcCallArg,
      scopeFile: 'all',
      scopeFunc: 'all',
    })
  }
  for (const funcCallRetVal of defaultFuncCallReturnValueTaintSource) {
    FuncCallReturnValueTaintSource.push({
      values: [0],
      calleeType: GinType,
      introPoint: 4,
      kind: 'GO_INPUT',
      fsig: funcCallRetVal,
      scopeFile: 'all',
      scopeFunc: 'all',
    })
  }
  return {
    TaintSource,
    FuncCallArgTaintSource,
    FuncCallReturnValueTaintSource,
  }
}

/** 通过 rtype 判断 callee 是否为 Gin 路由注册器（Engine 或 RouterGroup） */
function isGinRouteRegistrar(calleeObject: { rtype?: unknown }): boolean {
  const rtype = calleeObject?.rtype
  if (!rtype) return false
  let rtypeStr: string
  if (typeof rtype === 'string') {
    rtypeStr = rtype
  } else if (typeof rtype === 'object' && rtype !== null && 'name' in rtype) {
    rtypeStr = String((rtype as { name: unknown }).name)
  } else {
    try {
      rtypeStr = JSON.stringify(rtype)
    } catch {
      return false
    }
  }
  return rtypeStr.includes('gin.RouterGroup') || rtypeStr.includes('gin.Engine')
}

/** 沿 scope 链查找标识符对应的值（带环路与原型链防护） */
function lookupInScopeChain(name: string, scope: { _field?: Record<string, unknown>; parent?: any }): unknown {
  if (!name) return null
  const visited = new Set<any>()
  let current: { _field?: Record<string, unknown>; parent?: any } | null = scope
  while (current && !visited.has(current)) {
    visited.add(current)
    if (current._field && Object.prototype.hasOwnProperty.call(current._field, name)) {
      return current._field[name]
    }
    current = current.parent ?? null
  }
  return null
}

/** 从 scope 链中解析 AST 表达式（Identifier / MemberAccess）对应的运行时值 */
function resolveAstExpr(
  astNode: { type?: string; name?: string; object?: any; property?: { name?: string } },
  scope: any
): any {
  if (!astNode || !scope) return null
  if (astNode.type === 'Identifier') {
    return lookupInScopeChain(astNode.name ?? '', scope)
  }
  if (astNode.type === 'MemberAccess' && astNode.object && astNode.property?.name) {
    const obj = resolveAstExpr(astNode.object, scope)
    if (obj && obj._field && Object.prototype.hasOwnProperty.call(obj._field, astNode.property.name)) {
      return obj._field[astNode.property.name] ?? null
    }
  }
  return null
}

/**
 * 自采集路由，将注册的路由函数添加到entryPoints
 */
function collectRouteRegistry(callExpNode: any, calleeObject: any, argValues: any[], scope: any) {
  if (!callExpNode?.callee || !calleeObject || !Array.isArray(argValues)) {
    return null
  }
  const routeFCloses: any[] = []
  const propertyName = callExpNode.callee.property?.name
  const objectQid = calleeObject.qid
  const isQidMatch = RouteRegistryObject.some((ginPrefix) => objectQid?.startsWith(ginPrefix))
  const isRtypeMatch = isGinRouteRegistrar(calleeObject)
  if ((isQidMatch || isRtypeMatch) && RouteRegistryProperty.includes(propertyName)) {
    for (let i = 0; i < argValues.length; i++) {
      const rawArg = argValues[i]
      const candidates = Array.isArray(rawArg) ? rawArg : [rawArg]
      for (let cIdx = 0; cIdx < candidates.length; cIdx++) {
        const arg = candidates[cIdx]
        if (!arg || (arg.vtype !== 'fclos' && arg.vtype !== 'symbol')) continue
        const loc = arg.ast?.node?.loc ?? arg.ast?.fdef?.loc
        if (!loc) continue

        const hash = `${JSON.stringify(callExpNode.loc)}#${String(i)}#${JSON.stringify(loc)}`
        if (processedRouteRegistry.has(hash)) continue
        processedRouteRegistry.add(hash)

        const astArg = callExpNode.arguments?.[i]
        if (astArg?.type === 'CallExpression' && astArg.arguments?.length > 0) {
          const innerAstArg = astArg.arguments[0]
          const resolved = resolveAstExpr(innerAstArg, scope)
          if (resolved?.vtype === 'fclos' && (resolved.ast?.node?.loc || resolved.ast?.fdef?.loc)) {
            routeFCloses.push(resolved)
            continue
          }
        }
        routeFCloses.push(arg)
      }
    }
    return _.uniqBy(routeFCloses, (sym: any) => sym?.ast?.fdef ?? sym?.ast?.node ?? sym)
  }
  return null
}

/**
 *
 * @param packageManager
 */
function getGinDefaultEntrypoint(packageManager: any) {
  if (!packageManager) {
    return []
  }
  const ginDefaultEntrypointSymvals = AstUtil.satisfy(
    packageManager,
    (n: any) =>
      n?.vtype === 'fclos' &&
      n.ast?.node?.parameters &&
      AstUtil.prettyPrintAST(n.ast.node.parameters).includes(GinType),
    (_node: any, prop: any) => prop === '_field',
    null,
    true
  )
  if (Array.isArray(ginDefaultEntrypointSymvals) && ginDefaultEntrypointSymvals.length > 0) {
    const deduped = _.uniqBy(ginDefaultEntrypointSymvals, (sym: any) => sym?.ast?.fdef ?? sym?.ast?.node ?? sym)
    return deduped.map((symbols: any) => completeEntryPoint(symbols))
  }
  return []
}

/**
 *
 */
function clearProcessedRouteRegistry() {
  processedRouteRegistry.clear()
}

module.exports = {
  getGinEntryPointAndSource,
  collectRouteRegistry,
  clearProcessedRouteRegistry,
  getGinDefaultEntrypoint,
}
