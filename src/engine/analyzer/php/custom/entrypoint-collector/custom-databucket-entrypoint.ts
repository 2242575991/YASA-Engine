/**
 * 自定义 DataBucket entrypoint 采集器
 */
const EntryPoint = require('../../../common/entrypoint/entrypoint')
const Constant = require('../../../../../util/constant')
const logger = require('../../../../../util/logger')(__filename)
const {
  buildClassInheritanceMap,
  normalizePhpClassName,
  hasNonPublicOrAbstractModifier,
  normalizePhpShortFile,
  lookupParentsCaseInsensitive,
  EXCLUDED_METHODS,
} = require('../../sparta/entrypoint-collector/sparta-default-entrypoint')
const { DI_METHOD_NAMES } = require('./custom-mvc-controller-entrypoint')

const MAX_DEPTH = 10

/** DataBucket 基类名模式（大小写不敏感，endsWith 匹配） */
const DATABUCKET_BASE_PATTERNS = ['basedatabucket', 'databucket', 'basedatabacket', 'databacket']

/** DataBucket 类名后缀（大小写不敏感，endsWith 匹配）。允许多种历史拼写。 */
const DATABUCKET_SUFFIXES = ['databucket', 'databacket', 'databuck', 'bucket']

/** 基类名——跳过基类本身不当 entrypoint 采集 */
const DATABUCKET_BASE_CLASSES = new Set(['basedatabucket', 'databucket', 'basedatabacket', 'databacket'])

/**
 * 判断 className 是否为 DataBucket 类
 */
function isDataBucketClass(
  className: string,
  inheritanceMap: Map<string, Set<string>>,
  visited?: Set<string>
): boolean {
  if (typeof className !== 'string' || className.length === 0) return false
  const stripped = normalizePhpClassName(className) || className
  const lowerName = stripped.toLowerCase()

  if (DATABUCKET_SUFFIXES.some((s) => lowerName.endsWith(s))) return true

  if (!visited) visited = new Set()
  if (visited.has(lowerName) || visited.size >= MAX_DEPTH) return false
  visited.add(lowerName)

  const parents = inheritanceMap ? lookupParentsCaseInsensitive(stripped, inheritanceMap) : undefined
  if (!parents) return false
  for (const parent of parents) {
    const strippedParent = normalizePhpClassName(parent) || parent
    const lowerParent = strippedParent.toLowerCase()
    if (DATABUCKET_BASE_PATTERNS.some((p) => lowerParent.endsWith(p))) return true
    if (isDataBucketClass(strippedParent, inheritanceMap, visited)) return true
  }
  return false
}

/**
 * 判断方法是否为合法的 DataBucket 业务方法
 */
function isDataBucketMethod(funcDef: any): boolean {
  const name = funcDef?.id?.name
  if (!name || typeof name !== 'string') return false
  if (EXCLUDED_METHODS.has(name) || EXCLUDED_METHODS.has(name.toLowerCase())) return false
  if (DI_METHOD_NAMES.has(name.toLowerCase())) return false
  if (hasNonPublicOrAbstractModifier(funcDef)) return false

  const params = funcDef.parameters || funcDef.params
  if (!Array.isArray(params) || params.length < 1) return false
  return true
}

/**
 * 采集入口
 * @param analyzer PhpAnalyzer 实例
 * @param dir 项目根目录
 */
function findCustomDataBucketEntryPoints(analyzer: any, dir: string): any[] {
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
      if (!isDataBucketClass(className, inheritanceMap)) continue

      const lowerName = className.toLowerCase()
      if (DATABUCKET_BASE_CLASSES.has(lowerName)) continue

      const body = Array.isArray(cdef.body) ? cdef.body : cdef.body?.body
      if (!Array.isArray(body)) continue

      for (const member of body) {
        if (member?.type !== 'FunctionDefinition') continue
        if (!isDataBucketMethod(member)) continue

        const methodName = member.id.name
        const methodFclos = classVal.value?.[methodName]
        if (!methodFclos || methodFclos.vtype !== 'fclos') continue

        const ep = new EntryPoint(Constant.ENGIN_START_FUNCALL)
        ep.scopeVal = methodFclos.parent
        ep.argValues = []
        ep.functionName = methodName
        ep.filePath = shortFileName
        ep.attribute = 'CustomDataBucket'
        ep.packageName = undefined
        ep.entryPointSymVal = methodFclos
        entryPoints.push(ep)
      }
    }
  }

  logger.info(`[CustomDataBucket] 发现 ${entryPoints.length} 个 DataBucket entrypoints`)
  return entryPoints
}

module.exports = {
  findCustomDataBucketEntryPoints,
  isDataBucketClass,
  isDataBucketMethod,
}
