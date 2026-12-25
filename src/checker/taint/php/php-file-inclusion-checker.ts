import { getPhpInclusion, PHP_INCLUSION_NAMES, PhpFileInclusionGuards } from './php-file-inclusion-guards'
import type { PhpNode } from './php-file-inclusion-guards'

const PhpDefaultTaintChecker = require('./php-default-taint-checker')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Constant = require('../../../util/constant')
const Config = require('../../../config')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const { addMatchedSinkCount } = require('../common-kit/sink-util')
const entryPointConfig = require('../../../engine/analyzer/common/entrypoint/current-entrypoint')

const CHECKER_ID = 'taint_flow_php_file_inclusion'
const DESCRIPTION = 'Untrusted PHP file inclusion path (CWE-98)'

/** Opt-in inclusion checker: PHP imports are not function calls in uast-parser-php 0.2.16. */
class PhpFileInclusionChecker extends PhpDefaultTaintChecker {
  private guards = new PhpFileInclusionGuards()
  private active = false
  private readonly reported = new WeakSet<PhpNode>()

  constructor(resultManager: any) {
    super(resultManager)
    this.checkerId = CHECKER_ID
    if (this.checkerRuleConfigContent.sinks?.FuncCallTaintSink === undefined) {
      this.checkerRuleConfigContent.sinks = {
        ...this.checkerRuleConfigContent.sinks,
        FuncCallTaintSink: PHP_INCLUSION_NAMES.map((fsig) => ({ fsig, args: [0], attribute: 'CWE-98' })),
      }
    }
  }

  getCheckerId(): string {
    // The base constructor loads rules through this method, before subclass fields are initialized.
    return CHECKER_ID
  }

  prepareEntryPoints(analyzer: any): void {
    this.entryPoints = []
    super.prepareEntryPoints(analyzer)
    this.guards = new PhpFileInclusionGuards()
    for (const fileEntry of Object.values(analyzer.fileManager || {}) as any[]) {
      const file = analyzer.symbolTable?.get(typeof fileEntry === 'string' ? fileEntry : fileEntry.uuid)
      const root = file?.ast?.node
      if (root?.type !== 'CompileUnit' || (root.language && root.language !== 'php')) continue
      this.guards.analyze(root)
      if (Config.entryPointMode === 'ONLY_CUSTOM') continue
      const ep = new EntryPoint(Constant.ENGIN_START_FILE_BEGIN)
      ep.scopeVal = file
      ep.entryPointSymVal = file
      ep.filePath = root.loc?.sourcefile
      ep.attribute = 'PhpFileInclusion'
      this.entryPoints.push(ep)
    }
    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      for (const func of Object.values(analyzer.topScope?.context?.funcs || {}) as any[]) {
        if (func?.ast?.fdef?.type !== 'FunctionDefinition') continue
        if (this.entryPoints.some((ep: any) => ep.entryPointSymVal === func)) continue
        const ep = new EntryPoint(Constant.ENGIN_START_FUNCALL)
        ep.scopeVal = func.parent
        ep.entryPointSymVal = func
        ep.functionName = func.ast.fdef.id?.name
        ep.filePath = func.ast.fdef.loc?.sourcefile
        ep.attribute = 'PhpFileInclusion'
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
      const candidates = configured.functionName
        ? Object.values(analyzer.topScope?.context?.funcs || {}).filter(
            (func: any) =>
              func?.ast?.fdef?.id?.name === configured.functionName &&
              matches(func.ast.fdef.loc?.sourcefile, configured.filePath)
          )
        : (Object.values(analyzer.fileManager || {}) as any[])
            .map((entry) => analyzer.symbolTable?.get(typeof entry === 'string' ? entry : entry.uuid))
            .filter((file) => matches(file?.ast?.node?.loc?.sourcefile, configured.filePath))
      for (const symbol of candidates as any[]) {
        const ep = new EntryPoint(
          configured.functionName ? Constant.ENGIN_START_FUNCALL : Constant.ENGIN_START_FILE_BEGIN
        )
        ep.scopeVal = configured.functionName ? symbol.parent : symbol
        ep.entryPointSymVal = symbol
        ep.filePath = symbol.ast.node.loc?.sourcefile
        ep.functionName = configured.functionName
        ep.attribute = configured.attribute || 'PhpFileInclusionCustom'
        ep.argValues = configured.functionName ? [] : undefined
        this.entryPoints.push(ep)
      }
    }
  }

  checkByNameAndClassMatch(node: PhpNode, ...args: any[]): boolean | undefined {
    if (!this.active || !getPhpInclusion(node) || this.guards.isSafe(node)) return
    return super.checkByNameAndClassMatch(node, ...args)
  }

  triggerAtEndOfNode(analyzer: any, scope: any, node: PhpNode, state: any): void {
    if (!this.active || node?.type !== 'ImportExpression') return
    const inclusion = getPhpInclusion(node)
    if (!inclusion || this.guards.isSafe(node)) return
    const rule = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink?.find(
      (entry: any) => entry.fsig === inclusion.name
    )
    if (!rule) return

    // PHP's import interpreter resolves files without evaluating dynamicFrom. Evaluate the path here
    // so existing sources, propagation, trace provenance, and configured sanitizers remain in use.
    const value = analyzer.processInstruction(scope, inclusion.path, state)
    this.reportInclusion(scope, node, value, state)
  }

  triggerAtSymbolInterpretOfEntryPointAfter(analyzer: any): void {
    const ep = entryPointConfig.getCurrentEntryPoint()
    const owner = ep?.entryPointSymVal?.ast?.node
    if (!owner || !this.active) return
    const scope = ep.entryPointSymVal
    const state = analyzer.initState(scope)
    state.callstack = [{ vtype: owner.type === 'CompileUnit' ? 'scope' : 'fclos', ast: { node: owner } }]
    // The shared PHP interpreter may select only one abstract branch. Check remaining local
    // data-flow witnesses against the engine's source rules; never report untainted syntax alone.
    for (const site of this.guards.getRisks(owner)) {
      const rule = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink?.find(
        (entry: any) => entry.fsig === getPhpInclusion(site.node)?.name
      )
      if (this.reported.has(site.node) || rule?.sanitizerIds?.length) continue
      for (const origin of site.origins) {
        const value = analyzer.processInstruction(scope, origin, state)
        this.reportInclusion(scope, site.node, value, state)
        if (this.reported.has(site.node)) break
      }
    }
  }

  private reportInclusion(scope: any, node: PhpNode, value: any, state: any): void {
    const inclusion = getPhpInclusion(node)
    if (!inclusion || this.guards.isSafe(node)) return
    const rule = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink?.find(
      (entry: any) => entry.fsig === inclusion.name
    )
    if (!rule) return
    addMatchedSinkCount(1)
    const callNode = {
      ...node,
      type: 'CallExpression',
      callee: { type: 'Identifier', name: inclusion.name, loc: node.loc },
      arguments: [inclusion.path],
    }
    const fclos = { sid: inclusion.name, qid: inclusion.name, loc: node.loc }
    const callstack = [...(state?.callstack || [])]
    if (!callstack.some((frame: any) => ['scope', 'fclos'].includes(frame?.vtype) && frame.ast?.node?.loc)) {
      // A PHP file is an executable scope. The shared trace builder only counts scope/fclos frames.
      // Describe the actual file frame explicitly; no call or argument-passing edge is invented.
      const fileNode = scope?.ast?.node
      if (fileNode?.type === 'CompileUnit') callstack.unshift({ vtype: 'scope', ast: { node: fileNode } })
    }
    const sanitizers = SanitizerChecker.findSanitizerByIds(rule.sanitizerIds)
    const matches = SanitizerChecker.findTagAndMatchedSanitizer(
      callNode,
      fclos,
      [value],
      scope,
      'PHP_INPUT',
      true,
      sanitizers
    )
    for (const { nd, matchedSanitizerTags } of matches || []) {
      const finding = this.buildTaintFinding(
        CHECKER_ID,
        DESCRIPTION,
        callNode,
        nd,
        fclos,
        'PHP_INPUT',
        `${inclusion.name}\nSINK Attribute: ${rule.attribute || 'CWE-98'}`,
        matchedSanitizerTags,
        callstack,
        state?.callsites
      )
      if (finding && TaintOutputStrategy.isNewFinding(this.resultManager, finding)) {
        this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
        this.reported.add(node)
      }
    }
  }
}

module.exports = PhpFileInclusionChecker
