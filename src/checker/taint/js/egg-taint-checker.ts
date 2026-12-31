import type { CallInfo } from '../../../engine/analyzer/common/call-args'

const _ = require('lodash')
const BasicRuleHandler = require('../../common/rules-basic-handler')
const IntroduceTaint = require('../common-kit/source-util')
const IntroduceTaintForJs = require('./source-util-for-egg')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Constant = require('../../../util/constant')
const CommonUtil = require('../../../util/common-util')
const Loader = require('../../../util/loader')
const { matchSinkAtFuncCall } = require('../common-kit/sink-util')
const { getOrBuildCallInfo: getOrBuildCallInfoEgg } = require('../common-kit/call-info-util')
const Config = require('../../../config')
const eggHttpEgg = require('../../../engine/analyzer/javascript/egg/entrypoint-collector/egg-http')
const SanitizerCheckerEgg = require('../../sanitizer/sanitizer-checker')
const { handleException: handleExceptionEgg } = require('../../../engine/analyzer/common/exception-handler')
const logger = require('../../../util/logger')(__filename)
const TaintCheckerEgg = require('../taint-checker')
const TaintOutputStrategyEgg = require('../../common/output/taint-output-strategy')
const QidUnifyUtil = require('../../../util/qid-unify-util')

const TAINT_TAG_NAME_EGG = 'EGG_INPUT'

function normalizeEggPath(p: unknown): string {
  if (typeof p !== 'string' || p.length === 0) return ''
  return p
    .replace(/\\/g, '/')
    .replace(/\/+/g, '/')
    .replace(/^([A-Z]):\//, (_m, d: string) => `${d.toLowerCase()}:/`)
}

/**
 *
 */
class EggTaintChecker extends TaintCheckerEgg {
  /**
   *
   * @param resultManager
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_egg_input')
    this.entryPoints = []
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (Config.analyzer !== 'EggAnalyzer') {
      return
    }
    const { topScope, fileManager } = analyzer
    this.prepareEntryPoints(analyzer, topScope, fileManager)
    analyzer.entryPoints.push(...this.entryPoints)
    this.addSourceTagForSourceScope(TAINT_TAG_NAME_EGG, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME_EGG, this.checkerRuleConfigContent)
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtIdentifier(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (Config.analyzer !== 'EggAnalyzer') {
      return
    }
    try {
      IntroduceTaint.introduceTaintAtIdentifier(analyzer, scope, node, info.res, this.sourceScope.value)
    } catch (e: any) {
      handleExceptionEgg(
        e,
        `Exception in egg-taint-checker.triggerAtIdentifier`,
        `Exception in egg-taint-checker.triggerAtIdentifier`
      )
    }
  }

  /**
   *
   * @param analyzer
   * @param node
   * @param scope
   * @param state
   * @param info
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (Config.analyzer !== 'EggAnalyzer') {
      return
    }
    IntroduceTaintForJs.introduceTaintAtMemberAccess(info.res, this.sourceScope.value, node)
  }

  /** set entry points for Egg application's taint check
   *
   * @param analyzer
   * @param topScope
   * @param fileManager
   */
  prepareEntryPoints(analyzer: any, topScope: any, fileManager: any) {
    this.checkerRuleConfigContent = this.checkerRuleConfigContent || {}
    const { entrypoints: ruleConfigEntryPoints, sources: ruleConfigSources } = this.checkerRuleConfigContent
    const prepareEntryPointList: any[] = []
    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      logger.info('YASA collecting egg source and entrypoint...')
      // eslint-disable-next-line prefer-const
      let { selfCollectEntryPoints, selfCollectTaintSource } = eggHttpEgg.getEggHttpEntryPointsAndSources(
        analyzer.fileManager,
        analyzer
      )

      if (_.isEmpty(selfCollectEntryPoints) && _.isEmpty(ruleConfigEntryPoints)) {
        logger.info('[egg-taint-checker]Egg entryPoints are not found')
        return
      }
      if (_.isEmpty(selfCollectTaintSource) && (!ruleConfigSources || Object.keys(ruleConfigSources).length === 0)) {
        logger.info('[egg-taint-checker]Egg sources are not found')
        return
      }

      if (!_.isEmpty(selfCollectTaintSource)) {
        this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
        this.checkerRuleConfigContent.sources.TaintSource = this.checkerRuleConfigContent.sources.TaintSource || []
        this.checkerRuleConfigContent.sources.TaintSource = Array.isArray(
          this.checkerRuleConfigContent.sources.TaintSource
        )
          ? this.checkerRuleConfigContent.sources.TaintSource
          : [this.checkerRuleConfigContent.sources.TaintSource]
        this.checkerRuleConfigContent.sources.TaintSource.push(...selfCollectTaintSource)
        CommonUtil.initSourceScopeByTaintSourceWithLoc(
          this.sourceScope,
          this.checkerRuleConfigContent.sources.TaintSource
        )
      }
      if (!_.isEmpty(selfCollectEntryPoints)) {
        selfCollectEntryPoints.forEach((main: any) => {
          if (main) {
            const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
            entryPoint.argValues = []
            entryPoint.filePath = main.filePath
            entryPoint.functionName = main.functionName
            entryPoint.attribute = main.attribute
            prepareEntryPointList.push(entryPoint)
          }
        })
      }
    }
    if (!_.isEmpty(ruleConfigEntryPoints) && Config.entryPointMode !== 'SELF_COLLECT') {
      prepareEntryPointList.push(...ruleConfigEntryPoints)
    }
    if (!_.isEmpty(prepareEntryPointList)) {
      for (const entrypoint of prepareEntryPointList) {
        try {
          if (!entrypoint || typeof entrypoint.filePath !== 'string' || !entrypoint.filePath) {
            continue
          }
          const normalizedEpPath = normalizeEggPath(entrypoint.filePath)
          const filepath = normalizedEpPath.startsWith('/') ? normalizedEpPath.slice(1) : normalizedEpPath
          const arr = Loader.getFilePathProperties(filepath, { caseStyle: 'lower' })
          let fieldT = topScope
          arr.forEach((pathPart: any) => {
            fieldT = fieldT?.members?.get(pathPart)
          })
          const moduleMembers = topScope?.context?.modules?.members
          if ((!fieldT || fieldT.vtype === 'undefine') && moduleMembers && typeof moduleMembers.keys === 'function') {
            const targetNeedle = filepath
            for (const mod of moduleMembers.keys()) {
              const normMod = normalizeEggPath(mod)
              const modVal = moduleMembers.get(mod)
              if (
                targetNeedle &&
                (normMod === targetNeedle ||
                  normMod.endsWith(`/${targetNeedle}`) ||
                  normMod.includes(normalizedEpPath)) &&
                modVal?.ast?.node?.type === 'CompileUnit'
              ) {
                fieldT = modVal
                break
              }
            }
          }
          if (!fieldT || fieldT.vtype === 'undefine') {
            continue
          }
          if (entrypoint.functionName) {
            const func = entrypoint.functionName
            const valExport = fieldT
            const entryPointSymVal = CommonUtil.getFclosFromScope(valExport, func)
            if (entryPointSymVal?.vtype !== 'fclos') {
              continue
            }

            const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
            entryPoint.scopeVal = valExport
            entryPoint.functionName = entrypoint.functionName
            entryPoint.filePath = entrypoint.filePath
            entryPoint.attribute = entrypoint.attribute
            entryPoint.entryPointSymVal = entryPointSymVal
            this.entryPoints.push(entryPoint)
          } else {
            if (!fieldT?.ast?.node || fieldT.ast.node.type !== 'CompileUnit') continue
            const entryPoint = new EntryPoint(Constant.ENGIN_START_FILE_BEGIN)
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
          handleExceptionEgg(
            e,
            '[js-taint-checker]An Error Occurred in custom entrypoint',
            '[js-taint-checker]An Error Occurred in custom entrypoint'
          )
        }
      }
    }
  }

  /**
   *
   * @param analyzer
   * @param node
   * @param scope
   * @param state
   * @param info
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (Config.analyzer !== 'EggAnalyzer') {
      return
    }
    const { fclos, callInfo } = info
    const funcCallArgTaintSource = this.checkerRuleConfigContent.sources?.FuncCallArgTaintSource
    IntroduceTaint.introduceFuncArgTaintByRuleConfig(fclos?.object, node, callInfo, funcCallArgTaintSource)
    this.checkSinkAtFunctionCall(node, fclos, callInfo, state)
    this.checkByFieldMatch(node, fclos, callInfo, scope, state)
  }

  /**
   * FunctionCallAfter trigger
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (Config.analyzer !== 'EggAnalyzer') {
      return
    }
    const { fclos, ret } = info
    const funcCallReturnValueTaintSource = this.checkerRuleConfigContent.sources?.FuncCallReturnValueTaintSource

    IntroduceTaint.introduceTaintAtFuncCallReturnValue(fclos, node, ret, funcCallReturnValueTaintSource)
  }

  /**
   * NewExpression 构造器调用后触发 sink 匹配，语义对齐 triggerAtFunctionCallBefore。
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtNewExprAfter(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (Config.analyzer !== 'EggAnalyzer') {
      return
    }
    const { fclos } = info
    const callInfo = getOrBuildCallInfoEgg(info)
    this.checkSinkAtFunctionCall(node, fclos, callInfo, state)
    this.checkByFieldMatch(node, fclos, callInfo, scope, state)
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtFunctionDefinition(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (Config.analyzer !== 'EggAnalyzer') {
      return
    }
    CommonUtil.fillSourceScope(info.fclos, this.sourceScope)
  }

  /**
   *
   * @param node
   * @param fclos
   * @param callInfo
   * @param state
   */
  checkSinkAtFunctionCall(node: any, fclos: any, callInfo: CallInfo | undefined, state?: any) {
    const rules = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink
    if (_.isEmpty(rules)) {
      return
    }

    const matchedRules = matchSinkAtFuncCall(node, fclos, rules, callInfo)
    if (!Array.isArray(matchedRules) || matchedRules.length === 0) {
      return
    }

    for (const rule of matchedRules) {
      const args = BasicRuleHandler.prepareArgs(callInfo, fclos, rule)
      const sanitizers = SanitizerCheckerEgg.findSanitizerByIds(rule.sanitizerIds)
      const ndResultWithMatchedSanitizerTagsArray = SanitizerCheckerEgg.findTagAndMatchedSanitizer(
        node,
        fclos,
        args,
        null,
        TAINT_TAG_NAME_EGG,
        true,
        sanitizers
      )
      if (ndResultWithMatchedSanitizerTagsArray) {
        for (const ndResultWithMatchedSanitizerTags of ndResultWithMatchedSanitizerTagsArray) {
          const { nd } = ndResultWithMatchedSanitizerTags
          const { matchedSanitizerTags } = ndResultWithMatchedSanitizerTags
          let ruleName = rule.fsig
          if (typeof rule.attribute !== 'undefined') {
            const attrStr = Array.isArray(rule.attribute) ? rule.attribute.join(',') : rule.attribute
            ruleName += `\nSINK Attribute: ${attrStr}`
          }
          const taintFlowFinding = this.buildTaintFinding(
            this.getCheckerId(),
            this.desc,
            node,
            nd,
            fclos,
            TAINT_TAG_NAME_EGG,
            ruleName,
            matchedSanitizerTags,
            state?.callstack,
            state?.callsites
          )
          if (!TaintOutputStrategyEgg.isNewFinding(this.resultManager, taintFlowFinding)) continue
          this.resultManager.newFinding(taintFlowFinding, TaintOutputStrategyEgg.outputStrategyId)
        }
      }
    }
  }

  /**
   *
   * @param node
   * @param fclos
   * @param argvalues
   * @param scope
   * @param state
   */
  checkByFieldMatch(node: any, fclos: any, callInfo: CallInfo | undefined, scope: any, state?: any) {
    const rules = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink
    if (_.isEmpty(rules)) {
      return
    }

    let matched = false
    rules.some((rule: any) => {
      if (typeof rule.fsig !== 'string') {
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
      const callee = node?.callee
      if (!callee) return false
      if (callee.type === 'MemberAccess') {
        callName = callee.property?.name
      } else {
        // Identifier
        callName = callee.name
      }
      const CallFull = this.getObj(fclos)
      if (typeof CallFull === 'undefined') {
        return false
      }
      const lastIndexofCall = CallFull.lastIndexOf('.')
      if (ruleCallName !== '*' && ruleCallName !== callName) {
        if (lastIndexofCall >= 0) {
          // 补偿获取一次callName
          callName = CallFull.substring(lastIndexofCall + 1)
          if (ruleCallName !== callName) {
            return false
          }
        } else if (ruleCallName !== CallFull) {
          return false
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

      const create = true

      IntroduceTaint.matchAndMark(
        paths,
        scope,
        rule,
        () => {
          matched = true
        },
        create
      )
      if (matched) {
        const args = BasicRuleHandler.prepareArgs(callInfo, fclos, rule)
        const sanitizers = SanitizerCheckerEgg.findSanitizerByIds(rule.sanitizerIds)
        const ndResultWithMatchedSanitizerTagsArray = SanitizerCheckerEgg.findTagAndMatchedSanitizer(
          node,
          fclos,
          args,
          scope,
          TAINT_TAG_NAME_EGG,
          true,
          sanitizers
        )
        if (ndResultWithMatchedSanitizerTagsArray) {
          for (const ndResultWithMatchedSanitizerTags of ndResultWithMatchedSanitizerTagsArray) {
            const { nd } = ndResultWithMatchedSanitizerTags
            const { matchedSanitizerTags } = ndResultWithMatchedSanitizerTags
            let ruleName = rule.fsig
            if (typeof rule.attribute !== 'undefined') {
              const attrStr = Array.isArray(rule.attribute) ? rule.attribute.join(',') : rule.attribute
              ruleName += `\n` + `SINK Attribute: ${attrStr}`
            }
            const taintFlowFinding = this.buildTaintFinding(
              this.getCheckerId(),
              this.desc,
              node,
              nd,
              fclos,
              TAINT_TAG_NAME_EGG,
              ruleName,
              matchedSanitizerTags,
              state?.callstack,
              state?.callsites
            )

            if (!TaintOutputStrategyEgg.isNewFinding(this.resultManager, taintFlowFinding)) continue
            this.resultManager.newFinding(taintFlowFinding, TaintOutputStrategyEgg.outputStrategyId)
          }
        }
      }
      matched = false
    })
  }

  /**
   *
   * @param fclos
   */
  getObj(fclos: any, visited: Set<any> = new Set()): any {
    if (!fclos || typeof fclos !== 'object' || visited.has(fclos)) {
      return undefined
    }
    visited.add(fclos)
    if (typeof fclos.qid === 'string' && fclos.qid.length > 0) {
      let qid = fclos.qid.replace('Egg.Context', 'this.ctx')
      qid = qid.replace('Egg.Application', 'this.app')
      qid = qid.replace('this.app.service', 'this.ctx.service')
      qid = qid.replace('Egg.Request', 'this.ctx.request')
      const sourcefile = normalizeEggPath(fclos.ast?.node?.loc?.sourcefile)
      const maindirPrefix = normalizeEggPath(Config.maindirPrefix)
      if (sourcefile && maindirPrefix && sourcefile.startsWith(maindirPrefix)) {
        const prefix = sourcefile.substring(maindirPrefix.length).replace(/^\/+/, '')
        const lastDotIndex = prefix.lastIndexOf('.')
        const moduleRelNoExt = lastDotIndex >= 0 ? prefix.substring(0, lastDotIndex) : prefix
        if (moduleRelNoExt) {
          const dottedRel = moduleRelNoExt.replace(/\//g, '.')
          for (const candidatePrefix of [prefix, moduleRelNoExt, dottedRel]) {
            if (candidatePrefix && (qid.startsWith(`${candidatePrefix}.`) || qid.startsWith(`${candidatePrefix}/`))) {
              qid = qid.substring(candidatePrefix.length + 1)
              break
            }
          }
        }
      }
      return QidUnifyUtil.qidUnifyByRemoveAngleAndPrefix(qid)
    }
    if (fclos._this && typeof fclos._this === 'object' && fclos._this !== fclos) {
      const fromThis = this.getObj(fclos._this, visited)
      if (typeof fromThis === 'string' && fromThis.length > 0) {
        return fromThis
      }
    }
    if (typeof fclos.sid === 'string' && fclos.sid.length > 0) {
      return QidUnifyUtil.qidUnifyByRemoveAngleAndPrefix(fclos.sid)
    }
    return undefined
  }
}

module.exports = EggTaintChecker
