import {
  DESERIALIZATION_FUNCTIONS,
  PHAR_FUNCTIONS,
  PhpDeserializationGuards,
  phpFunctionName,
} from './php-deserialization-guards'

const TaintChecker = require('../taint-checker')
const Config = require('../../../config')
const BasicRules = require('../../common/rules-basic-handler')
const CommonUtil = require('../../../util/common-util')
const IntroduceTaint = require('../common-kit/source-util')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const CurrentEntryPoint = require('../../../engine/analyzer/common/entrypoint/current-entrypoint')
const Constant = require('../../../util/constant')

const CHECKER_ID = 'taint_flow_php_unsafe_deserialization'
const TAINT_TAG = 'PHP_DESERIALIZATION_INPUT'

/** Kept in code as well as the example rule file so --checkerIds works without --ruleConfigFile. */
const DEFAULT_SINKS = [
  ...DESERIALIZATION_FUNCTIONS.map((fsig) => ({ fsig, args: ['0'], attribute: 'PhpUnsafeDeserialization' })),
  ...PHAR_FUNCTIONS.map((fsig) => ({
    fsig,
    args: fsig === 'copy' ? ['0', '1'] : ['0'],
    attribute: 'PhpPharDeserialization',
  })),
]

class PhpDeserializationChecker extends TaintChecker {
  private guards = new PhpDeserializationGuards()

  constructor(resultManager: any) {
    super(resultManager, CHECKER_ID)
    this.checkerRuleConfigContent.sinks = this.checkerRuleConfigContent.sinks || {}
    if (!this.checkerRuleConfigContent.sinks.FuncCallTaintSink) {
      this.checkerRuleConfigContent.sinks.FuncCallTaintSink = DEFAULT_SINKS.map((rule) => ({
        ...rule,
        args: [...rule.args],
      }))
    }
  }

  triggerAtStartOfAnalyze(analyzer: any): void {
    for (const [file, scope] of analyzer.moduleScopes || []) {
      this.guards.index(scope.ast?.node, analyzer.sourceCodeCache.get(file) || [])
    }

    const rules = this.checkerRuleConfigContent
    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      rules.sources = rules.sources || {}
      const configured = rules.sources.TaintSource || []
      rules.sources.TaintSource = [
        ...(Array.isArray(configured) ? configured : [configured]),
        ...['_GET', '_POST', '_COOKIE', '_REQUEST', '_FILES', '_SERVER'].map((path) => ({
          className: '',
          path,
          scopeFile: 'all',
          scopeFunc: 'all',
        })),
      ]
      this.collectEntryPoints(analyzer)
    }
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG, rules)
    CommonUtil.initSourceScopeByTaintSourceWithLoc(this.sourceScope, rules.sources?.TaintSource)
    this.addSourceTagForSourceScope(TAINT_TAG, this.sourceScope.value)
  }

  /** Standalone collection deliberately does not depend on a callgraph/sanitizer checker being enabled. */
  private collectEntryPoints(analyzer: any): void {
    const entries: any[] = []
    const seen = new Set<any>()
    const add = (scope: any, type: string) => {
      const ast = scope?.ast?.node
      if (!ast || seen.has(ast) || !ast.loc?.sourcefile?.toLowerCase().endsWith('.php')) return
      if (type === Constant.ENGIN_START_FUNCALL && ast.type !== 'FunctionDefinition') return
      seen.add(ast)
      const ep = new EntryPoint(type)
      ep.scopeVal = type === Constant.ENGIN_START_FUNCALL ? scope.parent : scope
      ep.entryPointSymVal = scope
      ep.argValues = []
      ep.filePath = ast.loc.sourcefile
      ep.functionName = ast.id?.name
      ep.attribute = 'PhpDeserializationInput'
      entries.push(ep)
    }
    for (const scope of Object.values(analyzer.funcSymbolTable || {})) add(scope, Constant.ENGIN_START_FUNCALL)
    for (const [, module] of analyzer.moduleScopes || []) {
      add(module, Constant.ENGIN_START_FILE_BEGIN)
      for (const value of Object.values(module.value || {}) as any[]) {
        if (!value?.ast?.cdef) continue
        for (const method of Object.values(value.value || {})) add(method, Constant.ENGIN_START_FUNCALL)
      }
    }
    analyzer.mainEntryPoints = [...(analyzer.mainEntryPoints || []), ...entries]
  }

  triggerAtSymbolInterpretOfEntryPointBefore(analyzer: any, _scope: any, _node: any, state: any): void {
    if (Config.entryPointMode === 'ONLY_CUSTOM') return
    const entry = CurrentEntryPoint.getCurrentEntryPoint()?.entryPointSymVal
    if (entry?.ast?.node?.type !== 'FunctionDefinition') return
    for (const parameter of entry.ast.node.parameters || []) {
      const value = analyzer.processInstruction(entry, parameter.id || parameter, state)
      if (value?.taint) IntroduceTaint.markTaintSource(value, { path: parameter, kind: TAINT_TAG })
    }
  }

  triggerAtIdentifier(analyzer: any, scope: any, node: any, _state: any, info: any): void {
    IntroduceTaint.introduceTaintAtIdentifierDirect(analyzer, scope, node, info.res, this.sourceScope.value)
  }

  triggerAtFunctionCallAfter(_analyzer: any, _scope: any, node: any, _state: any, info: any): void {
    IntroduceTaint.introduceTaintAtFuncCallReturnValue(
      info.fclos,
      node,
      info.ret,
      this.checkerRuleConfigContent.sources?.FuncCallReturnValueTaintSource
    )
  }

  triggerAtFunctionCallBefore(_analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (!BasicRules.getPreprocessReady()) return
    const { fclos, callInfo } = info
    IntroduceTaint.introduceFuncArgTaintByRuleConfig(
      fclos?.object,
      node,
      callInfo,
      this.checkerRuleConfigContent.sources?.FuncCallArgTaintSource
    )
    const name = phpFunctionName(node)
    if (!name || !fclos || !callInfo) return
    if (name === 'unserialize' && this.guards.isSafeOptions(node)) return
    const isPhar = PHAR_FUNCTIONS.includes(name)
    const rules = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink || []
    for (const rule of rules) {
      if (String(rule.fsig).toLowerCase() !== name || rule.calleeType) continue
      for (const selector of rule.args || ['0']) {
        const index = Number(selector)
        if (!Number.isInteger(index) || index < 0 || (isPhar && this.guards.isSafePath(node, index))) continue
        const args = BasicRules.prepareArgs(callInfo, fclos, { ...rule, args: [String(index)] })
        const sanitizers = SanitizerChecker.findSanitizerByIds(rule.sanitizerIds)
        const matches = SanitizerChecker.findTagAndMatchedSanitizer(
          node,
          fclos,
          args,
          scope,
          TAINT_TAG,
          true,
          sanitizers
        )
        for (const { nd, matchedSanitizerTags } of matches || []) {
          // File entry points have no executeCall frame. Retain their real module scope for trace validation.
          const callstack = state?.callstack?.length ? state.callstack : [scope]
          const finding = this.buildTaintFinding(
            CHECKER_ID,
            this.desc,
            node,
            nd,
            fclos,
            TAINT_TAG,
            `${rule.fsig}\nSINK Attribute: ${rule.attribute || 'PhpUnsafeDeserialization'}`,
            matchedSanitizerTags,
            callstack,
            state?.callsites
          )
          if (!finding || !TaintOutputStrategy.isNewFinding(this.resultManager, finding)) continue
          finding.cwe = 'CWE-502'
          this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
        }
      }
    }
  }
}

module.exports = PhpDeserializationChecker
