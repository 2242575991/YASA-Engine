import type { CallInfo } from '../../../engine/analyzer/common/call-args'

const _ = require('lodash')
const path = require('path')
const QidUnifyUtil = require('../../../util/qid-unify-util')
const CallchainChecker = require('../callchain-checker')
const { matchSinkAtFuncCall, matchRegex } = require('../../taint/common-kit/sink-util')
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
const { loadPythonDefaultRule } = require('../../taint/python/python-taint-abstract-checker')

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
 * Python callchain checker
 * Only detects sink matches and outputs call chains without checking for taint
 */
class PythonCallchainChecker extends CallchainChecker {
  entryPoints: any[]

  /**
   * constructor
   * @param resultManager
   */
  constructor(resultManager: any) {
    super(resultManager, 'callchain_python')
    this.entryPoints = []
  }

  /**
   * starter trigger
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
    this.prepareEntryPoints(analyzer, Config.maindir, moduleManager, fileManager)
    analyzer.entryPoints = analyzer.entryPoints || []
    analyzer.entryPoints.push(...this.entryPoints)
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
        this.checkerRuleConfigContent.sources.TaintSource = this.checkerRuleConfigContent.sources.TaintSource || []
        this.checkerRuleConfigContent.sources.TaintSource = Array.isArray(
          this.checkerRuleConfigContent.sources.TaintSource
        )
          ? this.checkerRuleConfigContent.sources.TaintSource
          : [this.checkerRuleConfigContent.sources.TaintSource]
        this.checkerRuleConfigContent.sources.TaintSource.push(...firstDefaultRule.sources.TaintSource)
      }
      if (fileManager && analyzer) {
        const { pyFcEntryPointArray, pyFcEntryPointSourceArray } =
          findPythonFcEntryPointAndSource(dir, fileManager, analyzer) || {}
        if (Array.isArray(pyFcEntryPointArray)) {
          funCallEntryPoints.push(...pyFcEntryPointArray)
        }
        if (Array.isArray(pyFcEntryPointSourceArray)) {
          this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
          this.checkerRuleConfigContent.sources.TaintSource = this.checkerRuleConfigContent.sources.TaintSource || []
          this.checkerRuleConfigContent.sources.TaintSource = Array.isArray(
            this.checkerRuleConfigContent.sources.TaintSource
          )
            ? this.checkerRuleConfigContent.sources.TaintSource
            : [this.checkerRuleConfigContent.sources.TaintSource]
          this.checkerRuleConfigContent.sources.TaintSource.push(...pyFcEntryPointSourceArray)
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

    const fclosIndex = moduleManager ? buildFclosIndex(moduleManager, dir, extractRelativePath) : new Map()

    let unmatchedEntryPointCount = 0
    for (const funCallEntryPoint of funCallEntryPoints) {
      const rawFuncs = lookupFclosCrossPlatform(fclosIndex, funCallEntryPoint.filePath, funCallEntryPoint.functionName)

      if (!rawFuncs || _.isEmpty(rawFuncs)) {
        unmatchedEntryPointCount++
        continue
      }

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
        entryPoint.filePath = file?.ast?.node?.loc?.sourcefile
        entryPoint.attribute = fileEntryPoint.attribute
        entryPoint.packageName = undefined
        entryPoint.entryPointSymVal = file
        this.entryPoints.push(entryPoint)
      }
    }
  }

  /**
   * FunctionCall trigger
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any) {
    void analyzer
    void scope
    if (!info || !node) return
    const { fclos, callInfo } = info
    this.checkByNameMatch(node, fclos, callInfo, state)
    this.checkByFieldMatch(node, fclos, callInfo, state)
  }

  /**
   * check if sink matches by name
   * @param node
   * @param fclos
   * @param callInfo
   * @param state
   */
  checkByNameMatch(node: any, fclos: any, callInfo: CallInfo | undefined, state: any) {
    if (!node || fclos === undefined) {
      return
    }
    const rules = this.checkerRuleConfigContent?.sinks?.FuncCallTaintSink

    if (!Array.isArray(rules) || rules.length === 0 || !callInfo) return
    const matched = matchSinkAtFuncCall(node, fclos, rules, callInfo)
    const rule = Array.isArray(matched) && matched.length > 0 ? matched[0] : null

    if (rule) {
      const normalizedRule = rule.fsig ? rule : { ...rule, fsig: rule.fregex || 'unknown_python_sink' }
      this.findArgsAndAddNewFinding(node, callInfo, fclos, normalizedRule, state)
    }
  }

  /**
   *
   * @param node
   * @param fclos
   * @param callInfo
   * @param state
   */
  checkByFieldMatch(node: any, fclos: any, callInfo: CallInfo | undefined, state: any) {
    if (!node || !fclos) return
    const rules = this.checkerRuleConfigContent?.sinks?.FuncCallTaintSink
    if (_.isEmpty(rules)) {
      return
    }
    rules.some((rule: any): boolean => {
      const hasFsig = typeof rule?.fsig === 'string' && rule.fsig.length > 0
      const hasFregex = typeof rule?.fregex === 'string' && rule.fregex.length > 0
      if (!hasFsig && !hasFregex) {
        return false
      }
      const callFull = this.getObj(fclos)
      if (typeof callFull !== 'string' || callFull.length === 0) {
        return false
      }
      if (hasFsig && rule.fsig === callFull) {
        this.findArgsAndAddNewFinding(node, callInfo, fclos, rule, state)
        return true
      }
      if (
        hasFregex &&
        (matchRegex(rule.fregex, callFull) || (typeof fclos?.qid === 'string' && matchRegex(rule.fregex, fclos.qid)))
      ) {
        const normalizedRule = hasFsig ? rule : { ...rule, fsig: rule.fregex }
        this.findArgsAndAddNewFinding(node, callInfo, fclos, normalizedRule, state)
        return true
      }
      return false
    })
  }

  /**
   * get obj
   * @param fclos
   * @param visited
   */
  getObj(fclos: any, visited: Set<any> = new Set()): any {
    if (!fclos || visited.has(fclos)) {
      return undefined
    }
    visited.add(fclos)

    if (typeof fclos?.sid === 'string' && typeof fclos?.qid === 'undefined' && typeof fclos?._this === 'undefined') {
      const index = fclos.sid.indexOf('>.')
      const result = index !== -1 ? fclos.sid.substring(index + 2) : fclos.sid
      return QidUnifyUtil.removeParenthesesFromString(result)
    }
    if (typeof fclos?.qid === 'string') {
      const index = fclos.qid.indexOf('>.')
      const result = index !== -1 ? fclos.qid.substring(index + 2) : fclos.qid
      return QidUnifyUtil.removeParenthesesFromString(QidUnifyUtil.qidUnifyByRemoveAngleAndPrefix(result))
    }
    if (fclos?._this && fclos !== fclos._this && !visited.has(fclos._this)) {
      const resolved = this.getObj(fclos._this, visited)
      if (typeof resolved !== 'undefined') {
        return resolved
      }
    }
    if (typeof fclos?.sid === 'string') {
      const index = fclos.sid.indexOf('>.')
      const result = index !== -1 ? fclos.sid.substring(index + 2) : fclos.sid
      if (result) {
        return QidUnifyUtil.removeParenthesesFromString(QidUnifyUtil.qidUnifyByRemoveAngleAndPrefix(result))
      }
    }
    return undefined
  }
}

module.exports = PythonCallchainChecker
