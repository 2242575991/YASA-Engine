const _ = require('lodash')
const path = require('path')
const { PythonTaintAbstractChecker, loadPythonDefaultRule } = require('./python-taint-abstract-checker')
const CommonUtil = require('../../../util/common-util')
const { lodashCloneWithTag } = require('../../../util/clone-util')
const {
  findPythonFcEntryPointAndSource,
  buildFclosIndex,
  lookupFclos,
} = require('../../../engine/analyzer/python/common/entrypoint-collector/python-entrypoint')
const {
  findFunctionToolEntryPointAndSource,
} = require('../../../engine/analyzer/python/common/entrypoint-collector/function-tool-entrypoint')
const Constant = require('../../../util/constant')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Config = require('../../../config')
const { extractRelativePath } = require('../../../util/file-util')
const logger = require('../../../util/logger')(__filename)

const TAINT_TAG_NAME_PYTHON = 'PYTHON_INPUT'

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

/**
 *
 */
class PythonTaintChecker extends PythonTaintAbstractChecker {
  /**
   * constructor
   * @param resultManager
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_python_input_inner')
    this.entryPoints = []
  }

  /**
   * trigger at start of analyze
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
    this.addSourceTagForSourceScope(TAINT_TAG_NAME_PYTHON, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME_PYTHON, this.checkerRuleConfigContent)
  }

  /**
   * prepare entrypoint
   */
  prepareEntryPoints(analyzer: any, dir: any, moduleManager: any, fileManager: any) {
    this.entryPoints = []
    this.checkerRuleConfigContent = this.checkerRuleConfigContent || {}
    const funCallEntryPoints: any[] = []
    const fileEntryPoints: any[] = []
    const { entrypoints: ruleConfigEntryPoints } = this.checkerRuleConfigContent

    if (Config.entryPointMode === 'ONLY_CUSTOM') {
      const filenameAstObj: Record<string, any> = {}
      if (fileManager && typeof fileManager === 'object') {
        for (const filename of Object.keys(fileManager)) {
          const fileEntry = fileManager[filename]
          if (fileEntry?.astNode?._meta?.nodehash !== undefined) {
            filenameAstObj[filename] = fileEntry.astNode
          }
        }
      }
      const { functionToolEntryPointSourceArray } = findFunctionToolEntryPointAndSource(filenameAstObj, dir)
      if (functionToolEntryPointSourceArray && functionToolEntryPointSourceArray.length > 0) {
        this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
        this.checkerRuleConfigContent.sources.TaintSource = this.checkerRuleConfigContent.sources.TaintSource || []
        this.checkerRuleConfigContent.sources.TaintSource = Array.isArray(
          this.checkerRuleConfigContent.sources.TaintSource
        )
          ? this.checkerRuleConfigContent.sources.TaintSource
          : [this.checkerRuleConfigContent.sources.TaintSource]
        this.checkerRuleConfigContent.sources.TaintSource.push(...functionToolEntryPointSourceArray)
      }
    }

    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      const pythonDefaultRule = loadPythonDefaultRule()
      const firstDefaultRule = Array.isArray(pythonDefaultRule) ? pythonDefaultRule[0] : undefined
      if (
        Array.isArray(firstDefaultRule?.checkerIds) &&
        firstDefaultRule.checkerIds.includes(this.getCheckerId()) &&
        Array.isArray(firstDefaultRule?.sources?.TaintSource)
      ) {
        this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
        this.checkerRuleConfigContent.sources.TaintSource = this.checkerRuleConfigContent.sources.TaintSource || []
        this.checkerRuleConfigContent.sources.TaintSource = Array.isArray(
          this.checkerRuleConfigContent.sources.TaintSource
        )
          ? this.checkerRuleConfigContent.sources.TaintSource
          : [this.checkerRuleConfigContent.sources.TaintSource]
        this.checkerRuleConfigContent.sources.TaintSource.push(...firstDefaultRule.sources.TaintSource)
      }
      if (fileManager && analyzer) {
        const { pyFcEntryPointArray, pyFcEntryPointSourceArray, lifespanGlobalAssignments } =
          findPythonFcEntryPointAndSource(dir, fileManager, analyzer)
        if (pyFcEntryPointArray) {
          funCallEntryPoints.push(...pyFcEntryPointArray)
        }
        if (pyFcEntryPointSourceArray) {
          this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
          this.checkerRuleConfigContent.sources.TaintSource = this.checkerRuleConfigContent.sources.TaintSource || []
          this.checkerRuleConfigContent.sources.TaintSource = Array.isArray(
            this.checkerRuleConfigContent.sources.TaintSource
          )
            ? this.checkerRuleConfigContent.sources.TaintSource
            : [this.checkerRuleConfigContent.sources.TaintSource]
          this.checkerRuleConfigContent.sources.TaintSource.push(...pyFcEntryPointSourceArray)
        }
        if (Array.isArray(lifespanGlobalAssignments) && lifespanGlobalAssignments.length > 0 && moduleManager) {
          for (const { filename, assignmentNode } of lifespanGlobalAssignments) {
            const modClos = moduleManager.members?.get(filename)
            if (!modClos) continue
            const savedEntryFclos = analyzer.entry_fclos
            const savedThisFClos = analyzer.thisFClos
            analyzer.entry_fclos = modClos
            analyzer.thisFClos = modClos
            try {
              const state = analyzer.initState(modClos)
              analyzer.processInstruction(modClos, assignmentNode, state)
            } catch (_e) {
              logger.info(`lifespan global assignment failed for ${filename}`)
            } finally {
              analyzer.entry_fclos = savedEntryFclos
              analyzer.thisFClos = savedThisFClos
            }
          }
        }
      }
    }

    if (Config.entryPointMode !== 'SELF_COLLECT' && !_.isEmpty(ruleConfigEntryPoints)) {
      for (const entrypoint of ruleConfigEntryPoints) {
        if (entrypoint.functionName) {
          const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
          entryPoint.filePath = entrypoint.filePath
          entryPoint.functionName = entrypoint.functionName
          entryPoint.attribute = entrypoint.attribute
          entryPoint.funcLocStart = entrypoint.funcLocStart
          entryPoint.funcLocEnd = entrypoint.funcLocEnd
          funCallEntryPoints.push(entryPoint)
        } else {
          const entryPoint = new EntryPoint(Constant.ENGIN_START_FILE_BEGIN)
          entryPoint.filePath = entrypoint.filePath
          entryPoint.attribute = entrypoint.attribute
          fileEntryPoints.push(entryPoint)
        }
      }
    }

    const fclosIndex = moduleManager ? buildFclosIndex(moduleManager, dir, extractRelativePath) : new Map()

    let unmatchedEntryPointCount = 0
    for (const funCallEntryPoint of funCallEntryPoints) {
      const rawFuncs = lookupFclosCrossPlatform(fclosIndex, funCallEntryPoint.filePath, funCallEntryPoint.functionName)

      if (!rawFuncs || _.isEmpty(rawFuncs)) {
        unmatchedEntryPointCount++
        continue
      }

      const dedupedFuncs: any[] = _.uniqBy(rawFuncs, (value: any) => value?.ast?.fdef ?? value?.ast?.node ?? value)
      const valFuncs: any[] = dedupedFuncs.filter((value: any) => value?.ast?.node != null)

      for (const valFunc of valFuncs) {
        const overloaded = valFunc.overloaded
        if (funCallEntryPoint.funcLocStart != null && overloaded != null && overloaded.length > 0) {
          const matched = overloaded.filter((ol: any) => ol.loc?.start?.line === funCallEntryPoint.funcLocStart)
          const matchedOverload = matched.length > 0 ? matched[0] : null
          const mainMatches = valFunc.ast?.node?.loc?.start?.line === funCallEntryPoint.funcLocStart
          if (matchedOverload) {
            const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
            entryPoint.filePath = funCallEntryPoint.filePath
            entryPoint.functionName = funCallEntryPoint.functionName
            entryPoint.attribute = funCallEntryPoint.attribute
            entryPoint.skipDecorators = funCallEntryPoint.skipDecorators
            const cloned = lodashCloneWithTag(valFunc)
            const clonedDef = _.clone(matchedOverload)
            // Preserve the AstRef `{ node, fdef }` container rather than overwriting `cloned.ast` with a raw AST node
            cloned.ast = { ...(cloned.ast || {}), node: clonedDef, fdef: clonedDef }
            cloned.overloaded = []
            entryPoint.entryPointSymVal = cloned
            this.entryPoints.push(entryPoint)
          } else if (mainMatches) {
            const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
            entryPoint.filePath = funCallEntryPoint.filePath
            entryPoint.functionName = funCallEntryPoint.functionName
            entryPoint.attribute = funCallEntryPoint.attribute
            entryPoint.skipDecorators = funCallEntryPoint.skipDecorators
            const cloned = lodashCloneWithTag(valFunc)
            cloned.overloaded = []
            entryPoint.entryPointSymVal = cloned
            this.entryPoints.push(entryPoint)
          } else {
            const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
            entryPoint.filePath = funCallEntryPoint.filePath
            entryPoint.functionName = funCallEntryPoint.functionName
            entryPoint.attribute = funCallEntryPoint.attribute
            entryPoint.skipDecorators = funCallEntryPoint.skipDecorators
            entryPoint.entryPointSymVal = valFunc
            this.entryPoints.push(entryPoint)
          }
        } else {
          const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
          entryPoint.filePath = funCallEntryPoint.filePath
          entryPoint.functionName = funCallEntryPoint.functionName
          entryPoint.attribute = funCallEntryPoint.attribute
          entryPoint.skipDecorators = funCallEntryPoint.skipDecorators
          entryPoint.entryPointSymVal = valFunc
          this.entryPoints.push(entryPoint)
        }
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
        entryPoint.filePath = file?.ast?.node?.loc?.sourcefile
        entryPoint.attribute = fileEntryPoint.attribute
        entryPoint.packageName = undefined
        entryPoint.entryPointSymVal = file
        this.entryPoints.push(entryPoint)
      }
    }

    CommonUtil.initSourceScopeByTaintSourceWithLoc(this.sourceScope, this.checkerRuleConfigContent.sources?.TaintSource)
  }
}

module.exports = PythonTaintChecker
