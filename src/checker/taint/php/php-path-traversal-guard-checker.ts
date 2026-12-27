import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import { PHP_PATH_TRAVERSAL_SINKS, PhpPathTraversalGuards } from './php-path-traversal-guards'
import type { PhpPathNode, PhpPathSinkRule } from './php-path-traversal-guards'

const PhpDefaultTaintChecker = require('./php-default-taint-checker')
const BasicRuleHandler = require('../../common/rules-basic-handler')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Constant = require('../../../util/constant')
const Config = require('../../../config')
const CurrentEntryPoint = require('../../../engine/analyzer/common/entrypoint/current-entrypoint')
const { matchSinkAtFuncCallWithCalleeType, addMatchedSinkCount } = require('../common-kit/sink-util')

const CHECKER_ID = 'taint_flow_php_path_traversal_guard'
const DESCRIPTION = 'Untrusted PHP filesystem or archive path (CWE-22)'

/** Opt-in filesystem checker. Sources, interprocedural taint and SARIF use the existing PHP engine. */
class PhpPathTraversalGuardChecker extends PhpDefaultTaintChecker {
  private guards = new PhpPathTraversalGuards()
  private active = false
  private replaying = false
  private reported = new WeakMap<PhpPathNode, Set<string>>()

  constructor(resultManager: any) {
    super(resultManager)
    this.checkerId = CHECKER_ID
    // An explicit empty sink list disables reporting. Only an absent list selects the fallback.
    if (this.checkerRuleConfigContent.sinks?.FuncCallTaintSink === undefined) {
      this.checkerRuleConfigContent.sinks = {
        ...this.checkerRuleConfigContent.sinks,
        FuncCallTaintSink: PHP_PATH_TRAVERSAL_SINKS.map((rule) => ({ ...rule, args: [...rule.args] })),
      }
    }
  }

  getCheckerId(): string {
    // Rule loading invokes this method during the base constructor.
    return CHECKER_ID
  }

  prepareEntryPoints(analyzer: any): void {
    this.active = false
    this.entryPoints = []
    this.guards = new PhpPathTraversalGuards()
    this.reported = new WeakMap()
    super.prepareEntryPoints(analyzer)
    for (const entry of Object.values(analyzer.fileManager || {}) as any[]) {
      const file = analyzer.symbolTable?.get(typeof entry === 'string' ? entry : entry.uuid)
      const root = file?.ast?.node
      if (root?.type !== 'CompileUnit' || (root.language && root.language !== 'php')) continue
      this.guards.analyze(root)
      if (Config.entryPointMode === 'ONLY_CUSTOM') continue
      const ep = new EntryPoint(Constant.ENGIN_START_FILE_BEGIN)
      ep.scopeVal = file
      ep.entryPointSymVal = file
      ep.filePath = root.loc?.sourcefile
      ep.attribute = 'PhpPathTraversal'
      this.entryPoints.push(ep)
    }
    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      for (const func of Object.values(analyzer.topScope?.context?.funcs || {}) as any[]) {
        if (
          func?.ast?.fdef?.type !== 'FunctionDefinition' ||
          this.entryPoints.some((ep: any) => ep.entryPointSymVal === func)
        )
          continue
        const ep = new EntryPoint(Constant.ENGIN_START_FUNCALL)
        ep.scopeVal = func.parent
        ep.entryPointSymVal = func
        ep.functionName = func.ast.fdef.id?.name
        ep.filePath = func.ast.fdef.loc?.sourcefile
        ep.attribute = 'PhpPathTraversal'
        ep.argValues = []
        this.entryPoints.push(ep)
      }
    }
    this.active = true
  }

  prepareRuleConfigEntryPoints(analyzer: any): void {
    const normalize = (file: string): string => file.replace(/\\/g, '/')
    const matches = (actual: string | undefined, requested: string): boolean =>
      !!actual && (normalize(actual) === normalize(requested) || normalize(actual).endsWith('/' + normalize(requested)))
    for (const configured of this.checkerRuleConfigContent.entrypoints || []) {
      if (typeof configured.filePath !== 'string') continue
      const symbols = configured.functionName
        ? Object.values(analyzer.topScope?.context?.funcs || {}).filter(
            (func: any) =>
              func?.ast?.fdef?.id?.name === configured.functionName &&
              matches(func.ast.fdef.loc?.sourcefile, configured.filePath)
          )
        : (Object.values(analyzer.fileManager || {}) as any[])
            .map((entry) => analyzer.symbolTable?.get(typeof entry === 'string' ? entry : entry.uuid))
            .filter((file) => matches(file?.ast?.node?.loc?.sourcefile, configured.filePath))
      for (const symbol of symbols as any[]) {
        const ep = new EntryPoint(
          configured.functionName ? Constant.ENGIN_START_FUNCALL : Constant.ENGIN_START_FILE_BEGIN
        )
        ep.scopeVal = configured.functionName ? symbol.parent : symbol
        ep.entryPointSymVal = symbol
        ep.filePath = symbol.ast.node.loc?.sourcefile
        ep.functionName = configured.functionName
        ep.attribute = configured.attribute || 'PhpPathTraversalCustom'
        ep.argValues = configured.functionName ? [] : undefined
        this.entryPoints.push(ep)
      }
    }
  }

  private configuredRule(sink: PhpPathSinkRule): any {
    return this.checkerRuleConfigContent.sinks?.FuncCallTaintSink?.find(
      (rule: any) =>
        typeof rule.fsig === 'string' &&
        rule.fsig.toLowerCase() === sink.fsig.toLowerCase() &&
        String(rule.calleeType || '').toLowerCase() === String(sink.calleeType || '').toLowerCase()
    )
  }

  checkByNameAndClassMatch(
    node: PhpPathNode,
    fclos: any,
    callInfo: CallInfo | undefined,
    scope: any,
    state?: any
  ): boolean | undefined {
    if (!this.active || this.replaying || !callInfo || !fclos) return
    const site = this.guards.assessments.get(node)
    const rule = site
      ? this.configuredRule(site.sink)
      : matchSinkAtFuncCallWithCalleeType(
          node,
          fclos,
          this.checkerRuleConfigContent.sinks?.FuncCallTaintSink || [],
          scope,
          callInfo
        )?.[0]
    if (!rule) return
    addMatchedSinkCount(1)
    for (const selector of rule.args || []) {
      const index = Number(selector)
      if (!Number.isInteger(index) || index < 0 || this.guards.isSafe(node, index)) continue
      const args = BasicRuleHandler.prepareArgs(callInfo, fclos, { ...rule, args: [String(index)] })
      this.report(node, fclos, args, scope, state, rule, `path:${index}`)
    }
    return true
  }

  triggerAtSymbolInterpretOfEntryPointAfter(analyzer: any): void {
    const ep = CurrentEntryPoint.getCurrentEntryPoint()
    const owner = ep?.entryPointSymVal?.ast?.node
    if (!this.active || !owner) return
    const scope = ep.entryPointSymVal
    const state = analyzer.initState(scope)
    state.callstack = [{ vtype: owner.type === 'CompileUnit' ? 'scope' : 'fclos', ast: { node: owner } }]
    // The shared interpreter can choose a single abstract branch. Replay only local data-flow
    // witnesses, and require the engine to confirm that each witness carries PHP_INPUT taint.
    this.replaying = true
    try {
      for (const site of this.guards.getRisks(owner)) {
        const rule = this.configuredRule(site.sink)
        if (!rule || rule.sanitizerIds?.length) continue
        const fclos = {
          sid: site.sink.fsig,
          qid: site.sink.calleeType ? `${site.sink.calleeType}.${site.sink.fsig}` : site.sink.fsig,
          loc: site.node.loc,
        }
        for (const arg of site.arguments) {
          const key = `${arg.kind}:${arg.index}`
          if (arg.safe || !rule.args?.map(Number).includes(arg.index) || this.reported.get(site.node)?.has(key))
            continue
          for (const origin of arg.origins) {
            const value = analyzer.processInstruction(scope, origin, state)
            this.report(site.node, fclos, [value], scope, state, rule, key)
            if (this.reported.get(site.node)?.has(key)) break
          }
        }
      }
    } finally {
      this.replaying = false
    }
  }

  private report(node: PhpPathNode, fclos: any, args: any[], scope: any, state: any, rule: any, key: string): void {
    if (this.reported.get(node)?.has(key)) return
    const callstack = [...(state?.callstack || [])]
    if (!callstack.some((frame: any) => ['scope', 'fclos'].includes(frame?.vtype) && frame.ast?.node?.loc)) {
      const owner = scope?.ast?.node
      if (owner?.type === 'CompileUnit') callstack.unshift({ vtype: 'scope', ast: { node: owner } })
    }
    const sanitizers = SanitizerChecker.findSanitizerByIds(rule.sanitizerIds)
    const matches = SanitizerChecker.findTagAndMatchedSanitizer(node, fclos, args, scope, 'PHP_INPUT', true, sanitizers)
    for (const { nd, matchedSanitizerTags } of matches || []) {
      const finding = this.buildTaintFinding(
        CHECKER_ID,
        DESCRIPTION,
        node,
        nd,
        fclos,
        'PHP_INPUT',
        `${rule.calleeType ? `${rule.calleeType}::` : ''}${rule.fsig}\nSINK Attribute: ${rule.attribute || 'CWE-22'}`,
        matchedSanitizerTags,
        callstack,
        state?.callsites
      )
      if (finding && TaintOutputStrategy.isNewFinding(this.resultManager, finding)) {
        this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
        const keys = this.reported.get(node) || new Set<string>()
        keys.add(key)
        this.reported.set(node, keys)
      }
    }
  }
}

module.exports = PhpPathTraversalGuardChecker
