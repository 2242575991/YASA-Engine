import type { CallInfo } from '../../../engine/analyzer/common/call-args'

const _ = require('lodash')
const CallchainChecker = require('../callchain-checker')
const { matchSinkAtFuncCall } = require('../../taint/common-kit/sink-util')
const config = require('../../../config')
const QidUnifyUtil = require('../../../util/qid-unify-util')
const Config = require('../../../config')

function normalizeJsRelPath(p: unknown): string {
  if (typeof p !== 'string') return ''
  return p
    .replace(/\\/g, '/')
    .replace(/^\.\/+/, '')
    .replace(/^\/+/, '')
}

function pathsMatchCrossPlatform(a: unknown, b: unknown): boolean {
  const na = normalizeJsRelPath(a)
  const nb = normalizeJsRelPath(b)
  if (!na || !nb) return false
  return na === nb || na.endsWith(`/${nb}`) || nb.endsWith(`/${na}`)
}

/**
 * JavaScript callchain checker
 * Only detects sink matches and outputs call chains without checking for taint
 */
class JsCallchainChecker extends CallchainChecker {
  entryPoints: any[]

  /**
   * constructor
   * @param resultManager
   */
  constructor(resultManager: any) {
    super(resultManager, 'callchain_js')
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
    const { topScope } = analyzer
    const loader = require('../../../util/loader')
    const commonUtil = require('../../../util/common-util')
    const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
    const constValue = require('../../../util/constant')
    const { handleException } = require('../../../engine/analyzer/common/exception-handler')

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

    const { entrypoints: ruleConfigEntryPoints } = this.checkerRuleConfigContent
    if (config.entryPointMode !== 'SELF_COLLECT') {
      const prepareEntryPointList = []
      if (!_.isEmpty(ruleConfigEntryPoints)) {
        prepareEntryPointList.push(...ruleConfigEntryPoints)
      }
      if (!_.isEmpty(prepareEntryPointList)) {
        for (const entrypoint of prepareEntryPointList) {
          if (!entrypoint || typeof entrypoint.filePath !== 'string' || !entrypoint.filePath) {
            continue
          }
          try {
            const filepath = normalizeJsRelPath(entrypoint.filePath)
            let fieldT = topScope
            if (topScope) {
              try {
                const arr = loader.getFilePathProperties(filepath, { caseStyle: 'lower' })
                arr.forEach((seg: any) => {
                  fieldT = fieldT?.members?.get(seg)
                })
              } catch (_lookupErr) {
                fieldT = undefined
              }
            }
            if ((!fieldT || fieldT.vtype === 'undefine') && topScope?.context?.modules?.members) {
              for (const [mod, modVal] of topScope.context.modules.members.entries()) {
                if (pathsMatchCrossPlatform(mod, filepath) && modVal?.ast?.node?.type === 'CompileUnit') {
                  fieldT = modVal
                  break
                }
              }
            }

            if (entrypoint.functionName) {
              if (!fieldT) continue
              const func = entrypoint.functionName
              const valExport = fieldT
              const entryPointSymVal = commonUtil.getFclosFromScope(valExport, func)
              if (entryPointSymVal?.vtype !== 'fclos') {
                continue
              }

              const entryPoint = new EntryPoint(constValue.ENGIN_START_FUNCALL)
              entryPoint.scopeVal = entryPointSymVal.parent
              entryPoint.functionName = entrypoint.functionName
              entryPoint.filePath = entrypoint.filePath
              entryPoint.attribute = entrypoint.attribute
              entryPoint.entryPointSymVal = entryPointSymVal
              this.entryPoints.push(entryPoint)
            } else {
              if (!fieldT?.ast?.node || fieldT.ast.node.type !== 'CompileUnit') continue
              const entryPoint = new EntryPoint(constValue.ENGIN_START_FILE_BEGIN)
              entryPoint.scopeVal = fieldT
              entryPoint.argValues = undefined
              entryPoint.functionName = undefined
              entryPoint.filePath = fieldT?.ast?.node?.loc?.sourcefile
              entryPoint.attribute = entrypoint.attribute
              entryPoint.packageName = undefined
              entryPoint.entryPointSymVal = fieldT
              this.entryPoints.push(entryPoint)
            }
          } catch (e: any) {
            handleException(
              e,
              '[js-callchain-checker]An Error Occurred in custom entrypoint',
              '[js-callchain-checker]An Error Occurred in custom entrypoint'
            )
          }
        }
      }
    }

    // 使用 callgraph 边界 + file 作为 entrypoint
    if (config.entryPointMode !== 'ONLY_CUSTOM') {
      const fullCallGraphFileEntryPoint = require('../../common/full-callgraph-file-entrypoint')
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

    analyzer.entryPoints = analyzer.entryPoints || []
    analyzer.entryPoints.push(...this.entryPoints)

    this.backfillEntrypoints(constValue)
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
    this.checkSinkMatch(node, fclos, callInfo, state)
    this.checkByFieldMatch(node, fclos, callInfo, state)
  }

  /**
   * check if sink matches by name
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
    const nodeCallee = node.callee || node

    const matched = matchSinkAtFuncCall(node, fclos, rules, callInfo)
    let rule = Array.isArray(matched) && matched.length > 0 ? matched[0] : null

    if (!rule) {
      const functionName = fclos?.name || fclos?.ast?.node?.id?.name || nodeCallee?.name

      if (functionName) {
        for (const tspec of rules) {
          if (tspec?.fsig && (tspec.fsig === functionName || tspec.fsig.endsWith(`.${functionName}`))) {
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

    rules.some((rule: any) => {
      if (typeof rule?.fsig !== 'string') {
        return false
      }
      const paths = rule.fsig.split('.')
      const lastIndex = rule.fsig.lastIndexOf('.')
      let RuleObj = rule.fsig.substring(0, lastIndex)
      if (lastIndex === -1) {
        RuleObj = rule.fsig
      }
      const ruleCallName = paths[paths.length - 1]
      let callName
      const { callee } = node
      if (!callee) return false
      if (callee.type === 'MemberAccess') {
        callName = callee.property?.name
      } else {
        callName = callee.name
      }
      const CallFull = this.getObj(fclos)
      if (typeof CallFull !== 'string' || CallFull.length === 0) {
        return false
      }
      const lastIndexofCall = CallFull.lastIndexOf('.')
      if (ruleCallName !== '*' && ruleCallName !== callName) {
        if (lastIndexofCall >= 0) {
          callName = CallFull.substring(lastIndexofCall + 1)
          if (ruleCallName !== callName && rule.fsig.includes('.')) {
            return false
          }
        }
      }

      let CallObj = CallFull
      if (lastIndexofCall >= 0) {
        CallObj = CallFull.substring(0, lastIndexofCall)
      }
      if (CallObj !== RuleObj) {
        const result = QidUnifyUtil.removeParenthesesFromString(CallObj)
        if (result !== RuleObj) {
          if (!result.endsWith(`.${RuleObj}`) && !result.startsWith(`${RuleObj}.`)) {
            return false
          }
        }
      }
      this.findArgsAndAddNewFinding(node, callInfo, fclos, rule, state)
      return true
    })
  }

  /**
   *
   * @param fclos
   * @param visited
   */
  getObj(fclos: any, visited: Set<any> = new Set()): any {
    if (!fclos || visited.has(fclos)) {
      return undefined
    }
    visited.add(fclos)

    if (typeof fclos?.qid === 'undefined' && typeof fclos?._this === 'undefined') {
      return typeof fclos?.sid === 'string' ? QidUnifyUtil.qidUnifyByRemoveAngleAndPrefix(fclos.sid) : undefined
    }
    if (typeof fclos?.qid === 'string') {
      let qid = fclos.qid.replace(/Egg\.Context/g, 'this.ctx')
      qid = qid.replace(/Egg\.Application/g, 'this.app')
      qid = qid.replace(/this\.app\.service/g, 'this.ctx.service')
      qid = qid.replace(/Egg\.Request/g, 'this.ctx.request')
      if (
        Config.maindirPrefix &&
        fclos.ast?.node?.loc?.sourcefile &&
        fclos.ast.node.loc.sourcefile.startsWith(Config.maindirPrefix)
      ) {
        const prefix = fclos.ast.node.loc.sourcefile.substring(Config.maindirPrefix.length)
        const lastDotIndex = prefix.lastIndexOf('.')
        const result = lastDotIndex >= 0 ? prefix.substring(0, lastDotIndex) : prefix
        if (result && qid.length > prefix.length) {
          qid = qid.substring(prefix.length + 1)
        }
      }
      return QidUnifyUtil.qidUnifyByRemoveAngleAndPrefix(qid)
    }
    if (fclos?._this && fclos !== fclos._this && !visited.has(fclos._this)) {
      const resolved = this.getObj(fclos._this, visited)
      if (typeof resolved !== 'undefined') {
        return resolved
      }
    }
    return typeof fclos?.sid === 'string' ? QidUnifyUtil.qidUnifyByRemoveAngleAndPrefix(fclos.sid) : undefined
  }

  /**
   * 回填 processModule 阶段产生的 finding 中为 YASADefault 的 entrypoint
   * @param constValue
   */
  backfillEntrypoints(constValue: any): void {
    const CallchainOutputStrategy = require('../../common/output/callchain-output-strategy')
    const category = this.resultManager?.findings?.[CallchainOutputStrategy.outputStrategyId]
    if (!Array.isArray(category) || this.entryPoints.length === 0) return

    for (const finding of category) {
      if (finding?.entrypoint?.filePath !== constValue.YASA_DEFAULT) continue

      const callstackInfo = finding.callstackInfo
      if (!Array.isArray(callstackInfo) || callstackInfo.length === 0) continue

      let matched = false
      for (const frame of callstackInfo) {
        if (!frame || frame.type === 1) continue
        for (const ep of this.entryPoints) {
          if (pathsMatchCrossPlatform(ep?.filePath, frame.file) && ep?.functionName === frame.function) {
            finding.entrypoint = {
              filePath: ep.filePath,
              functionName: ep.functionName,
              attribute: ep.attribute,
              funcReceiverType: ep.funcReceiverType || '',
            }
            matched = true
            break
          }
        }
        if (matched) break
      }
    }
  }
}

module.exports = JsCallchainChecker
