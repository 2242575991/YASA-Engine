import type { CallInfo } from '../../../engine/analyzer/common/call-args'

const _ = require('lodash')
const path = require('path')
const CallchainChecker = require('../callchain-checker')
const { matchSinkAtFuncCall, matchRegex } = require('../../taint/common-kit/sink-util')
const FullCallGraphFileEntryPoint = require('../../common/full-callgraph-file-entrypoint')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Constant = require('../../../util/constant')
const Config = require('../../../config')
const AstUtil = require('../../../util/ast-util')
const FileUtil = require('../../../util/file-util')
const logger = require('../../../util/logger')(__filename)

function normalizePathKey(p: string): string {
  return p
    .replace(/\\/g, '/')
    .replace(/\/+/g, '/')
    .replace(/^([a-z]):/, (_m: string, drive: string) => `${drive.toUpperCase()}:`)
}

function normalizeRelPath(p: unknown): string {
  if (typeof p !== 'string') return ''
  return p
    .replace(/\\/g, '/')
    .replace(/^\.\/+/, '')
    .replace(/^\/+/, '')
}

function matchesEntrypointFilePath(sourcefile: unknown, maindirPrefix: unknown, targetPath: unknown): boolean {
  if (typeof sourcefile !== 'string' || typeof targetPath !== 'string' || !targetPath) {
    return false
  }
  const normSource = sourcefile.replace(/\\/g, '/')
  const normTarget = normalizeRelPath(targetPath)
  if (!normTarget) return false
  const extracted = normalizeRelPath(FileUtil.extractAfterSubstring(sourcefile, maindirPrefix))
  return extracted === normTarget || normSource === normTarget || normSource.endsWith(`/${normTarget}`)
}

function resolvePhpFileSymbol(analyzer: any, topScope: any, relFilePath: unknown): any {
  if (typeof relFilePath !== 'string' || !relFilePath) return undefined
  const fileManager = analyzer?.fileManager ?? topScope?.context?.files
  if (!fileManager || typeof fileManager !== 'object') return undefined
  const rootDir = typeof Config.maindir === 'string' ? Config.maindir : ''
  const joined = rootDir ? path.join(rootDir, relFilePath) : relFilePath
  let rawEntry = fileManager[joined]
  if (rawEntry === undefined) {
    const targetNorm = normalizePathKey(joined)
    const relNorm = normalizeRelPath(relFilePath)
    for (const [k, v] of Object.entries(fileManager)) {
      const kNorm = normalizePathKey(k)
      if (kNorm === targetNorm || kNorm.endsWith(`/${relNorm}`)) {
        rawEntry = v
        break
      }
    }
  }
  if (!rawEntry) return undefined
  if (typeof rawEntry === 'string') {
    return analyzer?.symbolTable?.get?.(rawEntry)
  }
  if (typeof rawEntry === 'object' && typeof rawEntry.uuid === 'string' && !rawEntry.ast) {
    return analyzer?.symbolTable?.get?.(rawEntry.uuid) ?? rawEntry
  }
  return rawEntry
}

/**
 * PHP callchain checker
 * 仅检测 sink 匹配并输出调用链，不检查污点流
 * PHP 函数是全局的（无包前缀），fsig 匹配直接用函数名
 */
class PhpCallchainChecker extends CallchainChecker {
  entryPoints: any[]

  /**
   * constructor
   * @param resultManager
   */
  constructor(resultManager: any) {
    super(resultManager, 'callchain_php')
    this.entryPoints = []
  }

  /**
   * 启动触发：收集 PHP 入口点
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
    this.entryPoints = []
    this.checkerRuleConfigContent = this.checkerRuleConfigContent || {}
    const topScope = analyzer.topScope
    const packageRoot = topScope?.context?.packages

    try {
      logger.info('[PhpCallchainChecker] triggerAtStartOfAnalyze called')

      // 从 analyzer.checkerManager.Rules 获取规则配置
      const BasicRuleHandler = analyzer.getCheckerManager?.()?.Rules
      if (BasicRuleHandler && typeof BasicRuleHandler.getRules === 'function') {
        const allRules = BasicRuleHandler.getRules()
        if (Array.isArray(allRules) && allRules.length > 0) {
          for (const rule of allRules) {
            if (Array.isArray(rule?.checkerIds) && rule.checkerIds.includes(this.getCheckerId())) {
              _.merge(this.checkerRuleConfigContent, rule)
              break
            }
          }
        }
      }

      // 使用 FullCallGraphFileEntryPoint 收集调用图边界入口
      if (Config.entryPointMode !== 'ONLY_CUSTOM') {
        if (Config.cgAlgo === 'CHA' && analyzer.typeResolver) {
          FullCallGraphFileEntryPoint.makeFullCallGraphByType(analyzer, analyzer.typeResolver)
        } else {
          FullCallGraphFileEntryPoint.makeFullCallGraph(analyzer)
        }
        const fullCallGraphEntrypoint = FullCallGraphFileEntryPoint.getAllEntryPointsUsingCallGraph(
          analyzer.ainfo?.callgraph,
          analyzer
        )
        if (Array.isArray(fullCallGraphEntrypoint)) {
          this.entryPoints.push(...fullCallGraphEntrypoint)
        }

        // PHP 是脚本语言，也加入文件级别入口点
        const fileEntryPoints = FullCallGraphFileEntryPoint.getAllFileEntryPointsUsingFileManager(analyzer)
        if (Array.isArray(fileEntryPoints)) {
          this.entryPoints.push(...fileEntryPoints)
        }
      }
    } catch (err: any) {
      logger.error(`[PhpCallchainChecker] Error in entrypoint collection: ${err?.message}`)
      logger.error(`[PhpCallchainChecker] Stack: ${err?.stack}`)
    }

    // 使用用户规则中指定的 entrypoint
    const { entrypoints: ruleConfigEntryPoints } = this.checkerRuleConfigContent
    if (!_.isEmpty(ruleConfigEntryPoints) && Config.entryPointMode !== 'SELF_COLLECT') {
      logger.info(`[PhpCallchainChecker] Processing ${ruleConfigEntryPoints.length} custom entrypoints`)
      let unmatchedEntryPointCount = 0
      for (const entrypoint of ruleConfigEntryPoints) {
        if (!entrypoint || !entrypoint.filePath) continue
        logger.info(`[PhpCallchainChecker] Looking for: ${entrypoint.filePath}#${entrypoint.functionName}`)

        if (entrypoint.functionName) {
          if (!packageRoot) {
            unmatchedEntryPointCount++
            continue
          }
          const entryPointSymVal = AstUtil.satisfy(
            packageRoot,
            (n: any) =>
              n?.vtype === 'fclos' &&
              matchesEntrypointFilePath(n?.ast?.node?.loc?.sourcefile, Config.maindirPrefix, entrypoint.filePath) &&
              n?.ast?.node?.id?.name === entrypoint.functionName,
            (_n: any, prop: any) => prop === '_field',
            null,
            false
          )

          if (_.isEmpty(entryPointSymVal)) {
            unmatchedEntryPointCount++
            continue
          }

          const symValArray = Array.isArray(entryPointSymVal)
            ? _.uniqBy(entryPointSymVal, (value: any) => value?.ast?.fdef ?? value?.ast?.node ?? value)
            : [entryPointSymVal]

          for (const main of symValArray) {
            if (main) {
              const ep = new EntryPoint(Constant.ENGIN_START_FUNCALL)
              ep.scopeVal = main.parent
              ep.argValues = []
              ep.entryPointSymVal = main
              ep.filePath = entrypoint.filePath
              ep.functionName = entrypoint.functionName
              ep.attribute = entrypoint.attribute
              this.entryPoints.push(ep)
            }
          }
        } else {
          // 文件级入口：若 fileManager 中已解析对应 CompileUnit，绑定 scopeVal 与 entryPointSymVal
          const fileSym = resolvePhpFileSymbol(analyzer, topScope, entrypoint.filePath)
          const ep = new EntryPoint(Constant.ENGIN_START_FILE_BEGIN)
          ep.filePath = fileSym?.ast?.node?.loc?.sourcefile || entrypoint.filePath
          ep.attribute = entrypoint.attribute
          if (fileSym) {
            ep.scopeVal = fileSym
            ep.entryPointSymVal = fileSym
          }
          this.entryPoints.push(ep)
        }
      }
      if (unmatchedEntryPointCount > 0) {
        logger.warn(`[PhpCallchainChecker] ${unmatchedEntryPointCount} entrypoints unmatched`)
      }
    }

    logger.info(`[PhpCallchainChecker] Total entryPoints: ${this.entryPoints.length}`)
    analyzer.mainEntryPoints = this.entryPoints
  }

  /**
   * 函数调用触发：检测 sink 匹配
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
    this.checkSinkMatch(node, fclos, callInfo, state)
  }

  /**
   * 检查 sink 匹配
   * PHP 函数是全局的，使用 matchSinkAtFuncCall 按函数名直接匹配
   * @param node
   * @param fclos
   * @param callInfo
   * @param state
   */
  checkSinkMatch(node: any, fclos: any, callInfo: CallInfo | undefined, state: any) {
    if (!node || fclos === undefined) {
      return
    }
    const rules = this.checkerRuleConfigContent?.sinks?.FuncCallTaintSink

    if (!Array.isArray(rules) || rules.length === 0 || !callInfo) return

    const matched = matchSinkAtFuncCall(node, fclos, rules, callInfo)
    let rule = Array.isArray(matched) && matched.length > 0 ? matched[0] : null

    // 若未匹配到，尝试用 fclos 的 sid/qid 做回退匹配
    if (!rule) {
      const callName = this.resolvePhpCallName(fclos)
      if (callName) {
        const bareName = callName.replace(/^<global>\./, '').replace(/^\\+/, '')
        for (const tspec of rules) {
          if (tspec?.fsig && (tspec.fsig === callName || tspec.fsig === bareName)) {
            rule = tspec
            break
          }
          if (tspec?.fregex && (matchRegex(tspec.fregex, callName) || matchRegex(tspec.fregex, bareName))) {
            rule = tspec.fsig ? tspec : { ...tspec, fsig: tspec.fregex }
            break
          }
        }
      }
    }

    if (rule) {
      const normalizedRule = rule.fsig ? rule : { ...rule, fsig: rule.fregex || 'unknown_php_sink' }
      this.findArgsAndAddNewFinding(node, callInfo, fclos, normalizedRule, state)
    }
  }

  /**
   * 从 fclos 解析 PHP 调用名称
   * PHP 全局函数无包前缀，直接取函数名
   * @param fclos
   */
  resolvePhpCallName(fclos: any): string | undefined {
    // 优先取 sid（函数标识符名称）
    if (typeof fclos?.sid === 'string' && fclos.sid !== '') {
      return fclos.sid
    }
    // 回退到 qid
    if (typeof fclos?.qid === 'string' && fclos.qid !== '') {
      return fclos.qid
    }
    // 回退到 AST 节点名
    if (fclos?.ast?.node?.id?.name) {
      return fclos.ast.node.id.name
    }
    return undefined
  }
}

module.exports = PhpCallchainChecker
