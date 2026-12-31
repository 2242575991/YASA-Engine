import type { CallInfo } from '../../../engine/analyzer/common/call-args'

const _ = require('lodash')
const CallchainChecker = require('../callchain-checker')
const { matchSinkAtFuncCallWithCalleeType } = require('../../taint/common-kit/sink-util')
const GoEntryPoint = require('../../../engine/analyzer/golang/common/entrypoint-collector/go-default-entrypoint')
const FullCallGraphFileEntryPoint = require('../../common/full-callgraph-file-entrypoint')
const completeEntryPoint = require('../../taint/common-kit/entry-points-util')
const AstUtil = require('../../../util/ast-util')
const FileUtil = require('../../../util/file-util')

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

/**
 * Go callchain checker
 * Only detects sink matches and outputs call chains without checking for taint
 */
class GoCallchainChecker extends CallchainChecker {
  entryPoints: any[]

  /**
   * constructor
   * @param resultManager
   */
  constructor(resultManager: any) {
    super(resultManager, 'callchain_go')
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
    this.entryPoints = []
    this.checkerRuleConfigContent = this.checkerRuleConfigContent || {}
    const topScope = analyzer.topScope
    const packageRoot = topScope?.context?.packages
    const Config = require('../../../config')
    const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
    const Constant = require('../../../util/constant')
    const logger = require('../../../util/logger')(__filename)

    try {
      logger.info('[GoCallchainChecker] triggerAtStartOfAnalyze called')

      // 直接从 analyzer.checkerManager.Rules 获取规则配置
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

      // 1. 添加 main 入口点（如果不是 ONLY_CUSTOM 模式）
      if (Config.entryPointMode !== 'ONLY_CUSTOM') {
        if (packageRoot) {
          let mainEntryPoints = GoEntryPoint.getMainEntryPoints(packageRoot)
          if (!_.isEmpty(mainEntryPoints)) {
            if (Array.isArray(mainEntryPoints)) {
              mainEntryPoints = _.uniqBy(mainEntryPoints, (value: any) => value?.ast?.fdef ?? value?.ast?.node ?? value)
            } else {
              mainEntryPoints = [mainEntryPoints]
            }
            mainEntryPoints.forEach((main: any) => {
              if (main) {
                const entryPoint = completeEntryPoint(main)
                this.entryPoints.push(entryPoint)
              }
            })
          }
        }

        // 使用 callGraph 边界作为 entrypoint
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
      }
    } catch (err: any) {
      logger.error(`[GoCallchainChecker] Error in entrypoint collection: ${err?.message}`)
      logger.error(`[GoCallchainChecker] Stack: ${err?.stack}`)
    }

    // 2. 使用用户规则中指定的 entrypoint
    const { entrypoints: ruleConfigEntryPoints } = this.checkerRuleConfigContent
    if (!_.isEmpty(ruleConfigEntryPoints) && Config.entryPointMode !== 'SELF_COLLECT' && packageRoot) {
      logger.info(`[GoCallchainChecker] Processing ${ruleConfigEntryPoints.length} custom entrypoints`)
      let unmatchedEntryPointCount = 0
      for (const entrypoint of ruleConfigEntryPoints) {
        if (!entrypoint || !entrypoint.filePath || !entrypoint.functionName) {
          continue
        }
        logger.info(`[GoCallchainChecker] Looking for: ${entrypoint.filePath}#${entrypoint.functionName}`)
        let entryPointSymVal
        if (entrypoint.funcReceiverType) {
          entryPointSymVal = AstUtil.satisfy(
            packageRoot,
            (n: any) =>
              n?.vtype === 'fclos' &&
              matchesEntrypointFilePath(n?.ast?.node?.loc?.sourcefile, Config.maindirPrefix, entrypoint.filePath) &&
              n?.parent?.ast?.node?.type === 'ClassDefinition' &&
              n?.parent?.ast?.node?.id?.name === entrypoint.funcReceiverType &&
              n?.ast?.node?.id?.name === entrypoint.functionName,
            (_node: any, prop: any) => prop === '_field',
            null,
            false
          )
        } else {
          entryPointSymVal = AstUtil.satisfy(
            packageRoot,
            (n: any) => {
              const sourcefile = n?.ast?.node?.loc?.sourcefile
              const matches =
                n?.vtype === 'fclos' &&
                matchesEntrypointFilePath(sourcefile, Config.maindirPrefix, entrypoint.filePath) &&
                n?.ast?.node?.id?.name === entrypoint.functionName

              if (matches) {
                logger.info(`[GoCallchainChecker] Found match: ${sourcefile} -> ${n?.ast?.node?.id?.name}`)
              }
              return matches
            },
            (_node: any, prop: any) => prop === '_field',
            null,
            false
          )
        }

        if (_.isEmpty(entryPointSymVal)) {
          unmatchedEntryPointCount++
          continue
        }

        logger.info(
          `[GoCallchainChecker] Found ${Array.isArray(entryPointSymVal) ? entryPointSymVal.length : 1} match(es)`
        )
        const symValArray = Array.isArray(entryPointSymVal)
          ? _.uniqBy(entryPointSymVal, (value: any) => value?.ast?.fdef ?? value?.ast?.node ?? value)
          : [entryPointSymVal]
        for (const main of symValArray) {
          if (main) {
            const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
            entryPoint.scopeVal = main.parent
            entryPoint.argValues = []
            entryPoint.entryPointSymVal = main
            entryPoint.filePath = entrypoint.filePath
            entryPoint.functionName = entrypoint.functionName
            entryPoint.attribute = entrypoint.attribute
            entryPoint.funcReceiverType = main.funcReceiverType || entrypoint.funcReceiverType
            this.entryPoints.push(entryPoint)
          }
        }
      }
      if (unmatchedEntryPointCount > 0) {
        logger.warn(`[GoCallchainChecker] ${unmatchedEntryPointCount} entrypoints unmatched`)
      }
    }

    logger.info(`[GoCallchainChecker] Total entryPoints: ${this.entryPoints.length}`)
    analyzer.mainEntryPoints = this.entryPoints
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
    if (!info || !node) return
    const { fclos, callInfo } = info
    this.checkSinkMatch(node, fclos, callInfo, scope, state, analyzer)
  }

  /**
   * check if sink matches by name and class
   * @param node
   * @param fclos
   * @param callInfo
   * @param scope
   * @param state
   * @param analyzer 可选：携带 typeResolver 用于 Go interface → concrete 穿透
   */
  checkSinkMatch(node: any, fclos: any, callInfo: CallInfo | undefined, scope: any, state: any, analyzer?: any) {
    if (!node || fclos === undefined) {
      return
    }
    const rules = this.checkerRuleConfigContent?.sinks?.FuncCallTaintSink

    if (!Array.isArray(rules) || rules.length === 0 || !callInfo) return

    const nodeCallee = node.callee || node

    const matched = matchSinkAtFuncCallWithCalleeType(node, fclos, rules, scope, callInfo, analyzer)
    let rule = Array.isArray(matched) && matched.length > 0 ? matched[0] : null

    // 如果没有匹配到，尝试基于 AST node 的匹配（用于处理类型信息缺失的情况）
    if (!rule && nodeCallee?.type === 'MemberAccess') {
      const objectName = nodeCallee.object?.name
      const propertyName = nodeCallee.property?.name

      if (objectName && propertyName) {
        for (const tspec of rules) {
          if (tspec?.fsig === propertyName || tspec?.fsig === `${objectName}.${propertyName}`) {
            rule = tspec
            break
          }
        }
      }
    }

    if (rule) {
      this.findArgsAndAddNewFinding(node, callInfo, fclos, rule, state)
    }
  }
}

module.exports = GoCallchainChecker
