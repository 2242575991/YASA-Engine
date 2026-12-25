import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import { JavaXxeGuards, xxeNodeKey, type XxeNode } from './java-xxe-guards'

const JavaTaintAbstractChecker = require('./java-taint-abstract-checker')
const Source = require('../common-kit/source-util')
const Rules = require('../../common/rules-basic-handler')
const Sanitizer = require('../../sanitizer/sanitizer-checker')
const Output = require('../../common/output/taint-output-strategy')
const { matchSinkAtFuncCallWithCalleeType, addMatchedSinkCount } = require('../common-kit/sink-util')
const { getOrBuildCallInfo } = require('../common-kit/call-info-util')
const SourceLine = require('../../../engine/analyzer/common/source-line')
const AstUtil = require('../../../util/ast-util')
const Config = require('../../../config')
const FullCallGraph = require('../../common/full-callgraph-file-entrypoint')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Constant = require('../../../util/constant')
const DEFAULT_RULES = require('../../../../resource/example-rule-config/rule_config_java_xxe.json')[0]

const CHECKER_ID = 'taint_flow_java_xxe'
const TAG = 'JAVA_INPUT'

/** Opt-in XML input taint checker with instance- and creation-order-aware hardening. */
class JavaXxeChecker extends JavaTaintAbstractChecker {
  private readonly plans = new Map<string, JavaXxeGuards>()
  private readonly parameterSources = new Set<string>()
  private readonly usesBuiltinSinks: boolean

  constructor(resultManager: any) {
    super(resultManager, CHECKER_ID)
    this.entryPoints = []
    // Explicit checker selection works without a pack or external rule configuration.
    this.usesBuiltinSinks = this.checkerRuleConfigContent.sinks === undefined
    if (this.usesBuiltinSinks) {
      this.checkerRuleConfigContent.sinks = JSON.parse(JSON.stringify(DEFAULT_RULES.sinks))
    }
  }

  private registerMethod(method: XxeNode): JavaXxeGuards {
    const key = xxeNodeKey(method)
    let plan = this.plans.get(key)
    if (!plan) {
      plan = new JavaXxeGuards(method)
      this.plans.set(key, plan)
    }
    return plan
  }

  private planFor(node: XxeNode): JavaXxeGuards | undefined {
    const seen = new Set<XxeNode>()
    for (let current: XxeNode | undefined = node; current && !seen.has(current); current = current.parent) {
      if (current.type === 'FunctionDefinition') return this.registerMethod(current)
      seen.add(current)
    }
    return undefined
  }

  prepareEntryPoints(analyzer: any): void {
    // Publish fallback reachability rules after every pack checker has finished loading rule files.
    // This keeps helper bodies reachable in both standalone and pack modes.
    if (this.usesBuiltinSinks) {
      const registry = Rules.getRules()
      if (!registry.some((rule: any) => rule.sinks === this.checkerRuleConfigContent.sinks)) {
        registry.push({ checkerIds: [CHECKER_ID], sinks: this.checkerRuleConfigContent.sinks })
      }
    }
    const methods: Array<{ closure: any; method: XxeNode }> = []
    for (const closure of Object.values(analyzer.funcSymbolTable ?? {}) as any[]) {
      for (const method of new Set<XxeNode>(
        [closure.ast?.node, ...(closure.overloaded ?? [])].filter((n) => n?.type === 'FunctionDefinition')
      )) {
        this.registerMethod(method)
        methods.push({ closure, method })
      }
    }
    // Resolve scoped sources here using normalized paths, including Windows checkouts.
    this.sourceScope.value = this.sourceScope.value.flatMap((source: any) => {
      if (source.locStart !== undefined || typeof source.scopeFile !== 'string') return [source]
      const configured = source.scopeFile.replace(/\\/g, '/')
      const matches = methods.filter(({ method }) => {
        const file = String(method.loc?.sourcefile ?? '').replace(/\\/g, '/')
        return (
          (configured === 'all' || file === configured || file.endsWith(`/${configured.replace(/^\//, '')}`)) &&
          (source.scopeFunc === 'all' || source.scopeFunc === method.id?.name)
        )
      })
      return matches.length
        ? matches.map(({ method }) => ({
            ...source,
            scopeFile: method.loc?.sourcefile,
            locStart: method.parameters?.[0]?.loc?.start?.line ?? method.loc?.start?.line,
            locEnd: method.loc?.end?.line,
          }))
        : [source]
    })
    this.sourceScope.complete = this.sourceScope.value.every((s: any) => s.locStart !== undefined)
    // Imported XML APIs may be absent from the symbol table. Preserve their types for sink pruning.
    if (analyzer.typeResolver) FullCallGraph.makeFullCallGraphByType(analyzer, analyzer.typeResolver)
    else FullCallGraph.makeFullCallGraph(analyzer)
    for (const closure of Object.values(analyzer.funcSymbolTable ?? {}) as any[]) {
      for (const invocations of closure.invocationMap?.values() ?? []) {
        for (const invocation of invocations) {
          if (!invocation.callSite) continue
          const callee = this.planFor(invocation.callSite)?.calleeInfo(invocation.callSite)
          if (callee && /^(javax\.xml\.|org\.(xml\.sax\.|dom4j\.|jdom2?\.))/.test(callee.owner)) {
            invocation.calleeType = callee.owner
            invocation.fsig = callee.method
          }
        }
      }
    }

    const addEntry = (closure: any, method: XxeNode, config: any = {}): void => {
      const resolved = this.resolveOverloadedEntryPoint(closure, {
        ...config,
        funcLocStart: method.loc?.start?.line,
        funcLocEnd: method.loc?.end?.line,
      })
      if (!resolved) return
      const entry = new EntryPoint(Constant.ENGIN_START_FUNCALL)
      Object.assign(entry, config, {
        scopeVal: closure.parent,
        argValues: [],
        entryPointSymVal: resolved,
        functionName: method.id?.name,
        filePath: config.filePath ?? method.loc?.sourcefile,
      })
      this.entryPoints.push(entry)
    }
    if (Config.entryPointMode !== 'SELF_COLLECT') {
      for (const config of this.checkerRuleConfigContent.entrypoints ?? []) {
        if (typeof config.packageName !== 'string') continue
        const suffix = `${config.packageName.replace(/^\./, '')}.${config.functionName}`
        for (const { closure, method } of methods) {
          const qid = closure.logicalQid ?? closure.qid ?? ''
          if (!(qid === suffix || qid.endsWith(`.${suffix}`))) continue
          const file = String(method.loc?.sourcefile ?? '').replace(/\\/g, '/')
          const configured = String(config.filePath ?? '').replace(/\\/g, '/')
          if (configured && !(file === configured || file.endsWith(`/${configured.replace(/^\//, '')}`))) continue
          if (this.matchEntrypointFunction(method, config)) addEntry(closure, method, config)
        }
      }
    }
    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      this.entryPoints.push(...FullCallGraph.getAllEntryPointsUsingCallGraph(analyzer.ainfo?.callgraph, analyzer))
      this.entryPoints.push(...FullCallGraph.getAllFileEntryPointsUsingFileManager(analyzer))
      for (const { closure, method } of methods) {
        const servlet =
          ['doGet', 'doPost', 'service'].includes(method.id?.name) &&
          (method.parameters ?? []).some((p: XxeNode) =>
            /(?:Http)?ServletRequest$/.test(AstUtil.prettyPrint(p.varType))
          )
        if (
          !method._meta?.isPublic &&
          !method._meta?.modifiers?.includes('public') &&
          !method.modifiers?.includes('public') &&
          !servlet
        )
          continue
        addEntry(closure, method)
        for (const parameter of method.parameters ?? []) {
          // Public utility inputs are an explicit opt-in assumption; parser/factory objects are not inputs.
          if (
            !/(?:^|\.)(?:String|InputStream|Reader|File|URL|Source|InputSource)(?:\[\])?$/.test(
              AstUtil.prettyPrint(parameter.varType)
            )
          )
            continue
          this.parameterSources.add(xxeNodeKey(parameter.id))
        }
      }
    }
    const seen = new Set<string>()
    this.entryPoints = this.entryPoints.filter((entry: any) => {
      const key = xxeNodeKey(entry.entryPointSymVal?.ast?.node)
      if (!key || seen.has(key)) return false
      seen.add(key)
      return true
    })
  }

  triggerAtIdentifier(analyzer: any, scope: any, node: XxeNode, state: any, info: any): void {
    super.triggerAtIdentifier(analyzer, scope, node, state, info)
    if (info.res && this.parameterSources.has(xxeNodeKey(node)))
      Source.markTaintSource(info.res, { path: node, kind: TAG })
  }

  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: XxeNode, state: any, info: any): void {
    Source.introduceFuncArgTaintByRuleConfig(
      info.fclos?.object,
      node,
      info.callInfo,
      this.checkerRuleConfigContent.sources?.FuncCallArgTaintSource
    )
    this.checkByNameAndClassMatch(node, info.fclos, info.callInfo, scope, state, info, analyzer)
  }

  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: XxeNode, state: any, info: any): void {
    super.triggerAtFunctionCallAfter(analyzer, scope, node, state, info)
    if (info.ret && this.planFor(node)?.isServletSource(node)) {
      Source.markTaintSource(info.ret, { path: node, kind: TAG, replaceInheritedSource: true })
    }
  }

  triggerAtNewExprAfter(_analyzer: any, _scope: any, node: XxeNode, _state: any, info: any): void {
    if (!this.planFor(node)?.propagatesInput(node) || !info.ret?.setMisc || !info.ret.taint) return
    const callInfo = getOrBuildCallInfo(info)
    const donors = (callInfo?.callArgs?.args ?? [])
      .map((arg: any) => arg.value)
      .filter((v: any) => v && v !== info.ret && v.taint?.isTaintedRec)
      .map((v: any) =>
        SourceLine.addSrcLineInfo(v, node, node.loc?.sourcefile, 'CALL: ', AstUtil.prettyPrint(node.callee))
      )
    if (donors.length) {
      info.ret.setMisc('buffer', donors)
      info.ret.taint.mergeFrom(donors)
    }
  }

  checkByNameAndClassMatch(
    node: XxeNode,
    fclos: any,
    callInfo: CallInfo | undefined,
    scope: any,
    state: any,
    info: any,
    analyzer: any
  ): void {
    const effectiveCallInfo = callInfo ?? getOrBuildCallInfo(info)
    const sinkRules = this.assembleFunctionCallSinkRule()
    const rules = matchSinkAtFuncCallWithCalleeType(node, fclos, sinkRules, scope, effectiveCallInfo, analyzer)
    const plan = this.planFor(node)
    for (const rule of sinkRules) {
      if (!rules.includes(rule) && plan?.matchesCallee(node, rule)) {
        rules.push(rule)
        addMatchedSinkCount(1)
      }
    }
    // Suppression requires a typed, supported XML call and a must-proof at this exact callsite.
    for (const rule of rules) {
      if (plan?.matchesCallee(node, rule) && plan.protects(node)) continue
      const args = Rules.prepareArgs(effectiveCallInfo, fclos, rule)
      const sanitizers = Sanitizer.findSanitizerByIds(rule.sanitizerIds)
      const matches = Sanitizer.findTagAndMatchedSanitizer(node, fclos, args, scope, TAG, true, sanitizers)
      for (const { nd, matchedSanitizerTags } of matches ?? []) {
        if (matchedSanitizerTags.length) continue
        const finding = this.buildTaintFinding(
          CHECKER_ID,
          'Untrusted XML reaches an externally resolving parser (CWE-611)',
          node,
          nd,
          fclos,
          TAG,
          `${rule.fsig}\nSINK Attribute: ${rule.attribute ?? 'JavaXXE,CWE-611'}`,
          matchedSanitizerTags,
          state.callstack,
          state.callsites
        )
        if (finding && Output.isNewFinding(this.resultManager, finding))
          this.resultManager.newFinding(finding, Output.outputStrategyId)
      }
    }
  }
}

module.exports = JavaXxeChecker
