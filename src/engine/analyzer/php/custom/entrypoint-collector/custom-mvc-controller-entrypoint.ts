/**
 * 自定义 MVC 框架 Controller entrypoint 采集器（路由中立）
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
  EXCLUDED_METHODS,
} = require('../../sparta/entrypoint-collector/sparta-default-entrypoint')

/** 不作为 action 的 DI / 单例模板方法名（小写） */
const DI_METHOD_NAMES = new Set(['setinstance', 'getinstance'])

/**
 * 判断方法是否为自定义 MVC Controller 的合法 action
 * - 非魔术 / 非 DI 模板
 * - public 或未显式修饰（PHP 默认 public）
 * - 参数数 >= 1
 */
function isMvcActionMethod(funcDef: any): boolean {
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
function findCustomMvcControllerEntryPoints(analyzer: any, dir: string): any[] {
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
      if (!isControllerClass(className, inheritanceMap)) continue

      const lowerName = className.toLowerCase()
      if (lowerName === 'basecontroller' || lowerName === 'controller') continue

      const body = Array.isArray(cdef.body) ? cdef.body : cdef.body?.body
      if (!Array.isArray(body)) continue

      for (const member of body) {
        if (member?.type !== 'FunctionDefinition') continue
        if (!isMvcActionMethod(member)) continue

        const methodName = member.id.name
        const methodFclos = classVal.value?.[methodName]
        if (!methodFclos || methodFclos.vtype !== 'fclos') continue

        const ep = new EntryPoint(Constant.ENGIN_START_FUNCALL)
        ep.scopeVal = methodFclos.parent
        ep.argValues = []
        ep.functionName = methodName
        ep.filePath = shortFileName
        ep.attribute = 'CustomMvcController'
        ep.packageName = undefined
        ep.entryPointSymVal = methodFclos
        entryPoints.push(ep)
      }
    }
  }

  logger.info(`[CustomMvcController] 发现 ${entryPoints.length} 个 MVC Controller action entrypoints`)
  return entryPoints
}

module.exports = {
  findCustomMvcControllerEntryPoints,
  isMvcActionMethod,
  DI_METHOD_NAMES,
}
