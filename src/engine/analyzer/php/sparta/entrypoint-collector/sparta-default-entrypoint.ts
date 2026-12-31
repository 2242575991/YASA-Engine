/**
 * Sparta 框架 entrypoint 采集器
 *
 * Sparta 控制器模式：
 * - 继承 Controller / BaseController / 任何以 Controller 结尾的类
 * - action 方法签名：public function actionName($request, $response)
 * - 两个参数的方法被识别为 HTTP 入口
 */
const { extractRelativePath } = require('../../../../../util/file-util')
const EntryPoint = require('../../../common/entrypoint/entrypoint')
const Constant = require('../../../../../util/constant')
const logger = require('../../../../../util/logger')(__filename)

/** Controller 基类名模式（小写） */
const CONTROLLER_BASE_NAMES_LOWER = new Set(['controller', 'basecontroller'])
const CONTROLLER_SUFFIX_LOWER = 'controller'

/** PHP 魔术方法和内部方法，不作为 entrypoint */
const EXCLUDED_METHODS = new Set([
  '__construct',
  '__destruct',
  '__get',
  '__set',
  '__call',
  '__callStatic',
  '__isset',
  '__unset',
  '__sleep',
  '__wakeup',
  '__toString',
  '__invoke',
  '__clone',
  '__debugInfo',
  '__serialize',
  '__unserialize',
])

const DI_SINGLETON_METHODS = new Set(['setinstance', 'getinstance'])

function normalizePhpClassName(raw: any): string | undefined {
  if (!raw) return undefined
  let name: string | undefined
  if (typeof raw === 'string') {
    name = raw
  } else if (typeof raw === 'object') {
    name =
      (typeof raw.name === 'string' && raw.name) ||
      (typeof raw.value === 'string' && raw.value) ||
      (typeof raw.property?.name === 'string' && raw.property.name) ||
      (typeof raw.id?.name === 'string' && raw.id.name) ||
      undefined
  }
  if (!name) return undefined
  const stripped = name.split('\\').filter(Boolean).pop()
  return stripped || undefined
}

function hasNonPublicOrAbstractModifier(funcDef: any): boolean {
  const modifiers = funcDef?.modifiers
  if (!Array.isArray(modifiers)) return false
  for (const m of modifiers) {
    const kw = typeof m === 'string' ? m : m?.name || m?.value || m?.kind
    if (!kw) continue
    const lower = String(kw).toLowerCase()
    if (lower === 'private' || lower === 'protected' || lower === 'abstract') {
      return true
    }
  }
  return false
}

function normalizePhpShortFile(filename: string, dir: string): string {
  const rel = extractRelativePath(filename, dir)
  const target = typeof rel === 'string' && rel.length > 0 ? rel : filename
  return typeof target === 'string' ? target.replace(/\\/g, '/').replace(/\/+/g, '/') : ''
}

/**
 * 从所有文件的 AST 中构建类继承关系
 */
function buildClassInheritanceMap(moduleScopes: Map<string, any>): Map<string, Set<string>> {
  const inheritanceMap = new Map<string, Set<string>>()
  if (!moduleScopes || typeof moduleScopes[Symbol.iterator] !== 'function') {
    return inheritanceMap
  }

  for (const [, modClos] of moduleScopes) {
    if (!modClos?.value) continue
    for (const key of Object.keys(modClos.value)) {
      const val = modClos.value[key]
      const cdef = val?.ast?.cdef
      if (!cdef || cdef.type !== 'ClassDefinition') continue

      const className = normalizePhpClassName(cdef.id)
      if (!className) continue

      if (!inheritanceMap.has(className)) {
        inheritanceMap.set(className, new Set())
      }
      const parents = inheritanceMap.get(className)!

      if (Array.isArray(cdef.supers)) {
        for (const s of cdef.supers) {
          const parentName = normalizePhpClassName(s)
          if (parentName) parents.add(parentName)
        }
      }
      if (cdef.extends) {
        const extName = normalizePhpClassName(cdef.extends)
        if (extName) parents.add(extName)
      }
    }
  }
  return inheritanceMap
}

function lookupParentsCaseInsensitive(
  className: string,
  inheritanceMap: Map<string, Set<string>>
): Set<string> | undefined {
  const exact = inheritanceMap.get(className)
  if (exact) return exact
  const lower = className.toLowerCase()
  for (const [k, v] of inheritanceMap.entries()) {
    if (k.toLowerCase() === lower) return v
  }
  return undefined
}

const MAX_DEPTH = 10

/**
 * 递归检查 className 是否直接或间接继承自 Controller（PHP 类名大小写不敏感）
 */
function isControllerClass(
  className: string,
  inheritanceMap: Map<string, Set<string>>,
  visited?: Set<string>
): boolean {
  if (typeof className !== 'string' || className.length === 0) return false
  const stripped = normalizePhpClassName(className) || className
  const lower = stripped.toLowerCase()
  if (CONTROLLER_BASE_NAMES_LOWER.has(lower)) return true
  if (lower.endsWith(CONTROLLER_SUFFIX_LOWER)) return true
  if (!visited) visited = new Set()
  if (visited.has(lower) || visited.size >= MAX_DEPTH) return false
  visited.add(lower)
  const parents = inheritanceMap ? lookupParentsCaseInsensitive(stripped, inheritanceMap) : undefined
  if (!parents) return false
  for (const parent of parents) {
    if (isControllerClass(parent, inheritanceMap, visited)) return true
  }
  return false
}

/**
 * 判断方法是否为 Sparta action 方法
 * 特征：public 非魔术/非 abstract/非 DI 单例模板方法，参数 >= 2（$request, $response）
 */
function isActionMethod(funcDef: any): boolean {
  const name = funcDef?.id?.name
  if (!name || typeof name !== 'string') return false
  if (EXCLUDED_METHODS.has(name) || EXCLUDED_METHODS.has(name.toLowerCase())) return false
  if (DI_SINGLETON_METHODS.has(name.toLowerCase())) return false
  if (hasNonPublicOrAbstractModifier(funcDef)) return false
  const params = funcDef.parameters || funcDef.params
  if (!Array.isArray(params) || params.length < 2) return false
  return true
}

/**
 * 从 analyzer 的 moduleScopes 中扫描 Sparta Controller，收集 action entrypoints
 *
 * @param analyzer PhpAnalyzer 实例
 * @param dir 项目根目录
 * @returns entrypoint 数组
 */
function findSpartaEntryPoints(analyzer: any, dir: string): any[] {
  const entryPoints: any[] = []
  const moduleScopes: Map<string, any> = analyzer?.moduleScopes || new Map()

  if (!moduleScopes || moduleScopes.size === 0) return entryPoints

  const inheritanceMap = buildClassInheritanceMap(moduleScopes)

  for (const [filename, modClos] of moduleScopes) {
    if (!modClos?.value) continue
    const shortFileName = normalizePhpShortFile(filename, dir)

    for (const key of Object.keys(modClos.value)) {
      const val = modClos.value[key]
      const cdef = val?.ast?.cdef
      if (!cdef || cdef.type !== 'ClassDefinition') continue

      const className = normalizePhpClassName(cdef.id)
      if (!className) continue
      if (CONTROLLER_BASE_NAMES_LOWER.has(className.toLowerCase())) continue

      if (!isControllerClass(className, inheritanceMap)) continue

      const body = Array.isArray(cdef.body) ? cdef.body : cdef.body?.body
      if (!Array.isArray(body)) continue

      for (const member of body) {
        if (member?.type !== 'FunctionDefinition') continue
        if (!isActionMethod(member)) continue

        const methodName = member.id.name
        const ep = new EntryPoint(Constant.ENGIN_START_FUNCALL)
        ep.filePath = shortFileName
        ep.functionName = methodName
        ep.attribute = 'SpartaHTTP'
        const methodFclos = val.value?.[methodName]
        if (methodFclos && methodFclos.vtype === 'fclos') {
          ep.entryPointSymVal = methodFclos
          ep.scopeVal = methodFclos.parent
          ep.argValues = []
        }
        entryPoints.push(ep)
      }
    }
  }

  logger.info(`[SpartaEntrypoint] 发现 ${entryPoints.length} 个 Controller action entrypoints`)
  return entryPoints
}

module.exports = {
  findSpartaEntryPoints,
  isActionMethod,
  isControllerClass,
  buildClassInheritanceMap,
  normalizePhpClassName,
  hasNonPublicOrAbstractModifier,
  normalizePhpShortFile,
  lookupParentsCaseInsensitive,
  EXCLUDED_METHODS,
  DI_SINGLETON_METHODS,
}
