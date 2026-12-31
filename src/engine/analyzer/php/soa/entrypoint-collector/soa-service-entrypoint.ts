/**
 * SOA Service 框架 entrypoint 采集器
 *
 * SOA 服务模式：
 * - 类名以 Svc / Service 结尾，或继承 *BaseService / *Service
 * - 服务方法参数即为 RPC 用户输入，全部标记为 source
 * - 排除已由 Sparta 处理的 Controller 类
 */
const EntryPoint = require('../../../common/entrypoint/entrypoint')
const Constant = require('../../../../../util/constant')
const logger = require('../../../../../util/logger')(__filename)
const {
  buildClassInheritanceMap,
  isControllerClass,
  normalizePhpClassName,
  hasNonPublicOrAbstractModifier,
  normalizePhpShortFile,
  lookupParentsCaseInsensitive,
  EXCLUDED_METHODS,
  DI_SINGLETON_METHODS,
} = require('../../sparta/entrypoint-collector/sparta-default-entrypoint')

/** SOA Service 类名后缀（大小写不敏感匹配） */
const SERVICE_SUFFIXES = ['svc', 'service']

/** Service 基类名模式（大小写不敏感匹配） */
const SERVICE_BASE_PATTERNS = ['baseservice', 'service']

/** 抽象/基础 Service 基类名——跳过基类本身 */
const SERVICE_BASE_CLASSES = new Set(['baseservice', 'service'])

const MAX_DEPTH = 10

/**
 * 判断 className 是否为 SOA Service 类
 * 条件：类名以 Svc/Service 结尾，或继承链中包含 *BaseService/*Service
 * 排除 Controller 类（已由 Sparta 处理）
 */
function isServiceClass(className: string, inheritanceMap: Map<string, Set<string>>, visited?: Set<string>): boolean {
  if (typeof className !== 'string' || className.length === 0) return false
  const stripped = normalizePhpClassName(className) || className
  if (isControllerClass(stripped, inheritanceMap)) return false

  const lowerName = stripped.toLowerCase()

  if (SERVICE_SUFFIXES.some((suffix) => lowerName.endsWith(suffix))) return true

  if (!visited) visited = new Set()
  if (visited.has(lowerName) || visited.size >= MAX_DEPTH) return false
  visited.add(lowerName)

  const parents = inheritanceMap ? lookupParentsCaseInsensitive(stripped, inheritanceMap) : undefined
  if (!parents) return false
  for (const parent of parents) {
    const strippedParent = normalizePhpClassName(parent) || parent
    const lowerParent = strippedParent.toLowerCase()
    if (SERVICE_BASE_PATTERNS.some((pattern) => lowerParent.endsWith(pattern))) return true
    if (isServiceClass(strippedParent, inheritanceMap, visited)) return true
  }
  return false
}

/**
 * 判断方法是否为 SOA Service 方法
 * 条件：public 非魔术 / 非 abstract / 非 DI 单例方法，有 >= 1 个参数
 */
function isServiceMethod(funcDef: any): boolean {
  const name = funcDef?.id?.name
  if (!name || typeof name !== 'string') return false
  if (EXCLUDED_METHODS.has(name) || EXCLUDED_METHODS.has(name.toLowerCase())) return false
  if (DI_SINGLETON_METHODS.has(name.toLowerCase())) return false
  if (hasNonPublicOrAbstractModifier(funcDef)) return false
  const params = funcDef.parameters || funcDef.params
  if (!Array.isArray(params) || params.length < 1) return false
  return true
}

/**
 * 从 analyzer 的 moduleScopes 中扫描 SOA Service 类，直接解析方法 fclos 为完整 entrypoints。
 *
 * @param analyzer PhpAnalyzer 实例
 * @param dir 项目根目录
 * @returns 完整的 EntryPoint 数组（带 entryPointSymVal）
 */
function findSoaServiceEntryPoints(analyzer: any, dir: string): any[] {
  const entryPoints: any[] = []
  const moduleScopes: Map<string, any> = analyzer?.moduleScopes || new Map()

  if (!moduleScopes || moduleScopes.size === 0) return entryPoints

  const inheritanceMap = buildClassInheritanceMap(moduleScopes)

  for (const [filename, modClos] of moduleScopes) {
    if (!modClos?.value) continue
    const shortFileName = normalizePhpShortFile(filename, dir)

    for (const key of Object.keys(modClos.value)) {
      const classVal = modClos.value[key]
      const cdef = classVal?.ast?.cdef
      if (!cdef || cdef.type !== 'ClassDefinition') continue

      const className = normalizePhpClassName(cdef.id)
      if (!className) continue
      if (SERVICE_BASE_CLASSES.has(className.toLowerCase())) continue
      if (!isServiceClass(className, inheritanceMap)) continue

      const body = Array.isArray(cdef.body) ? cdef.body : cdef.body?.body
      if (!Array.isArray(body)) continue

      for (const member of body) {
        if (member?.type !== 'FunctionDefinition') continue
        if (!isServiceMethod(member)) continue

        const methodName = member.id.name
        const methodFclos = classVal.value?.[methodName]
        if (!methodFclos || methodFclos.vtype !== 'fclos') continue

        const ep = new EntryPoint(Constant.ENGIN_START_FUNCALL)
        ep.scopeVal = methodFclos.parent
        ep.argValues = []
        ep.functionName = methodName
        ep.filePath = shortFileName
        ep.attribute = 'SOAService'
        ep.packageName = undefined
        ep.entryPointSymVal = methodFclos
        entryPoints.push(ep)
      }
    }
  }

  logger.info(`[SoaServiceEntrypoint] 发现 ${entryPoints.length} 个 SOA Service entrypoints`)
  return entryPoints
}

module.exports = {
  findSoaServiceEntryPoints,
  isServiceClass,
  isServiceMethod,
}
