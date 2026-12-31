const _ = require('lodash')
const path = require('path')

const { PythonTaintAbstractChecker, loadPythonDefaultRule } = require('./python-taint-abstract-checker')
const CommonUtil = require('../../../util/common-util')
const {
  findPythonFcEntryPointAndSource,
  buildFclosIndex,
  lookupFclos,
} = require('../../../engine/analyzer/python/common/entrypoint-collector/python-entrypoint')
const Constant = require('../../../util/constant')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')

const Config = require('../../../config')
const { extractRelativePath } = require('../../../util/file-util')
const logger = require('../../../util/logger')(__filename)

const TAINT_TAG_NAME_PYTHON_DEFAULT = 'PYTHON_INPUT'

function normalizePathKey(p: string): string {
  return p
    .replace(/\\/g, '/')
    .replace(/\/+/g, '/')
    .replace(/^([a-z]):/, (_m: string, drive: string) => `${drive.toUpperCase()}:`)
}

function normalizeRelFclosFile(p: unknown): string {
  if (typeof p !== 'string') return ''
  return p.replace(/\\/g, '/').replace(/^\/+/, '')
}

function lookupFclosCrossPlatform(
  fclosIndex: Map<string, any[]>,
  filePath: string | null | undefined,
  functionName: string
): any[] | undefined {
  const exact = lookupFclos(fclosIndex, filePath, functionName)
  if (exact && exact.length > 0) return exact
  if (typeof filePath !== 'string' || typeof functionName !== 'string') return exact
  const targetFile = normalizeRelFclosFile(filePath)
  const suffix = `::${functionName}`
  const merged: any[] = []
  for (const [key, list] of fclosIndex.entries()) {
    if (!key.endsWith(suffix)) continue
    const rawFile = key.slice(0, key.length - suffix.length)
    if (normalizeRelFclosFile(rawFile) === targetFile && Array.isArray(list)) {
      merged.push(...list)
    }
  }
  return merged.length > 0 ? merged : undefined
}

function resolveFileSymbolFromManager(fileManager: any, symbolTable: any, baseDir: unknown, relFilePath: unknown): any {
  if (!fileManager || typeof fileManager !== 'object' || typeof relFilePath !== 'string' || !relFilePath) {
    return undefined
  }
  const rootDir =
    typeof baseDir === 'string' && baseDir ? baseDir : typeof Config.maindir === 'string' ? Config.maindir : ''
  const joined = rootDir ? path.join(rootDir, relFilePath) : relFilePath
  let rawEntry = fileManager[joined]
  if (rawEntry === undefined) {
    const targetNorm = normalizePathKey(joined)
    for (const [k, v] of Object.entries(fileManager)) {
      if (normalizePathKey(k) === targetNorm) {
        rawEntry = v
        break
      }
    }
  }
  if (!rawEntry) return undefined
  if (typeof rawEntry === 'string') {
    return symbolTable?.get?.(rawEntry)
  }
  if (typeof rawEntry === 'object' && typeof rawEntry.uuid === 'string' && !rawEntry.ast) {
    return symbolTable?.get?.(rawEntry.uuid) ?? rawEntry
  }
  return rawEntry
}

function mergeUniqueTaintSources(existing: any, incoming: any[]): any[] {
  const baseList = Array.isArray(existing) ? existing : existing ? [existing] : []
  const combined = [...baseList, ...incoming.filter(Boolean)]
  const seen = new Set<string>()
  const deduped: any[] = []
  for (const item of combined) {
    const key = JSON.stringify([
      item?.path,
      item?.scopeFunc,
      item?.scopeFile,
      item?.kind,
      item?.locStart,
      item?.locEnd,
      item?.attribute,
    ])
    if (!seen.has(key)) {
      seen.add(key)
      deduped.push(item)
    }
  }
  return deduped
}

/**
 *
 */
class PythonDefaultTaintChecker extends PythonTaintAbstractChecker {
  /**
   * constructor
   * @param resultManager
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_python_input')
    this.entryPoints = []
  }

  /**
   * trigger at start of analyze
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any) {
    void scope
    void node
    void state
    void info
    if (!analyzer) return
    const moduleManager = analyzer.topScope?.context?.modules
    const fileManager = analyzer.topScope?.context?.files
    this.checkerRuleConfigContent = this.checkerRuleConfigContent || {}
    this.prepareEntryPoints(analyzer, Config.maindir, moduleManager, fileManager)
    analyzer.entryPoints = analyzer.entryPoints || []
    analyzer.entryPoints.push(...this.entryPoints)
    this.addSourceTagForSourceScope(TAINT_TAG_NAME_PYTHON_DEFAULT, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME_PYTHON_DEFAULT, this.checkerRuleConfigContent)
  }

  /**
   * prepare entrypoint
   * @param analyzer
   * @param dir
   * @param moduleManager
   * @param fileManager
   */
  prepareEntryPoints(analyzer: any, dir: any, moduleManager: any, fileManager: any) {
    this.entryPoints = []
    this.checkerRuleConfigContent = this.checkerRuleConfigContent || {}
    const funCallEntryPoints: any[] = []
    const fileEntryPoints: any[] = []
    const { entrypoints: ruleConfigEntryPoints } = this.checkerRuleConfigContent

    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      const pythonDefaultRule = loadPythonDefaultRule()
      const firstDefaultRule = Array.isArray(pythonDefaultRule) ? pythonDefaultRule[0] : undefined
      if (
        Array.isArray(firstDefaultRule?.checkerIds) &&
        firstDefaultRule.checkerIds.includes(this.getCheckerId()) &&
        Array.isArray(firstDefaultRule?.sources?.TaintSource)
      ) {
        this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
        this.checkerRuleConfigContent.sources.TaintSource = mergeUniqueTaintSources(
          this.checkerRuleConfigContent.sources.TaintSource,
          firstDefaultRule.sources.TaintSource
        )
      }
      if (fileManager && analyzer) {
        const { pyFcEntryPointArray, pyFcEntryPointSourceArray } =
          findPythonFcEntryPointAndSource(dir, fileManager, analyzer) || {}
        if (Array.isArray(pyFcEntryPointArray)) {
          funCallEntryPoints.push(...pyFcEntryPointArray)
        }
        if (Array.isArray(pyFcEntryPointSourceArray) && pyFcEntryPointSourceArray.length > 0) {
          this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
          this.checkerRuleConfigContent.sources.TaintSource = mergeUniqueTaintSources(
            this.checkerRuleConfigContent.sources.TaintSource,
            pyFcEntryPointSourceArray
          )
        }
      }
    }

    if (Config.entryPointMode !== 'SELF_COLLECT' && !_.isEmpty(ruleConfigEntryPoints)) {
      for (const entrypoint of ruleConfigEntryPoints) {
        if (!entrypoint) continue
        if (entrypoint.functionName) {
          const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
          entryPoint.filePath = entrypoint.filePath
          entryPoint.functionName = entrypoint.functionName
          entryPoint.attribute = entrypoint.attribute
          funCallEntryPoints.push(entryPoint)
        } else if (entrypoint.filePath) {
          const entryPoint = new EntryPoint(Constant.ENGIN_START_FILE_BEGIN)
          entryPoint.filePath = entrypoint.filePath
          entryPoint.attribute = entrypoint.attribute
          fileEntryPoints.push(entryPoint)
        }
      }
    }

    // 构建 fclos 索引，一次遍历替代多次查找
    const fclosIndex = moduleManager ? buildFclosIndex(moduleManager, dir, extractRelativePath) : new Map()

    // 累加未匹配 EP 数，循环后聚合输出一行，避免逐条刷日志
    let unmatchedEntryPointCount = 0
    for (const funCallEntryPoint of funCallEntryPoints) {
      // 使用索引查找，兼容跨平台斜杠与前导分隔符差异
      const rawFuncs = lookupFclosCrossPlatform(fclosIndex, funCallEntryPoint.filePath, funCallEntryPoint.functionName)

      if (!rawFuncs || _.isEmpty(rawFuncs)) {
        unmatchedEntryPointCount++
        continue
      }

      // 去重并过滤缺失 AST 节点的异常闭包
      const dedupedFuncs: any[] = _.uniqBy(rawFuncs, (value: any) => value?.ast?.fdef ?? value?.ast?.node ?? value)
      const valFuncs: any[] = dedupedFuncs.filter((value: any) => value?.ast?.node != null || value?.ast?.fdef != null)

      for (const valFunc of valFuncs) {
        const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
        entryPoint.filePath = funCallEntryPoint.filePath
        entryPoint.functionName = funCallEntryPoint.functionName
        entryPoint.attribute = funCallEntryPoint.attribute
        entryPoint.entryPointSymVal = valFunc
        entryPoint.scopeVal = valFunc.parent
        this.entryPoints.push(entryPoint)
      }
    }
    if (unmatchedEntryPointCount > 0) {
      logger.info(`${unmatchedEntryPointCount} entrypoints unmatched`)
    }

    for (const fileEntryPoint of fileEntryPoints) {
      const file = resolveFileSymbolFromManager(fileManager, analyzer?.symbolTable, dir, fileEntryPoint.filePath)
      if (file?.ast?.node?.type === 'CompileUnit') {
        const entryPoint = new EntryPoint(Constant.ENGIN_START_FILE_BEGIN)
        entryPoint.scopeVal = file
        entryPoint.argValues = undefined
        entryPoint.functionName = undefined
        entryPoint.filePath = file?.ast?.node?.sourcefile || file?.ast?.node?.loc?.sourcefile
        entryPoint.attribute = fileEntryPoint.attribute
        entryPoint.packageName = undefined
        entryPoint.entryPointSymVal = file
        this.entryPoints.push(entryPoint)
      }
    }

    // 使用callgraph边界+file作为entrypoint
    const fullCallGraphFileEntryPoint = require('../../common/full-callgraph-file-entrypoint')
    if (Config.entryPointMode !== 'ONLY_CUSTOM' && analyzer) {
      fullCallGraphFileEntryPoint.makeFullCallGraph(analyzer)
      const fullCallGraphEntrypoint = fullCallGraphFileEntryPoint.getAllEntryPointsUsingCallGraph(
        analyzer.ainfo?.callgraph,
        analyzer
      )
      const fullFileEntrypoint = fullCallGraphFileEntryPoint.getAllFileEntryPointsUsingFileManager(analyzer)
      if (Array.isArray(fullCallGraphEntrypoint)) {
        this.entryPoints.push(...fullCallGraphEntrypoint)
      }
      if (Array.isArray(fullFileEntrypoint)) {
        this.entryPoints.push(...fullFileEntrypoint)
      }
    }

    CommonUtil.initSourceScopeByTaintSourceWithLoc(this.sourceScope, this.checkerRuleConfigContent.sources?.TaintSource)
  }
}

module.exports = PythonDefaultTaintChecker
