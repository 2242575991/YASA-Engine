import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import {
  getPhpCommandSink,
  getPhpCommandOrigins,
  isPhpCommandGuarded,
  PHP_COMMAND_SINKS,
  type PhpCommandNode,
} from './php-cmd-injection-guards'

const PhpDefaultTaintChecker = require('./php-default-taint-checker')
const BasicRuleHandler = require('../../common/rules-basic-handler')
const CommonUtil = require('../../../util/common-util')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Constant = require('../../../util/constant')
const Config = require('../../../config')
const FindingUtil = require('../../../util/finding-util')

const CHECKER_ID = 'taint_flow_php_cmd_injection_guard'
const TAG = 'PHP_INPUT'

/** Opt-in CWE-78 checker. Source collection and trace construction reuse the PHP checker. */
class PhpCmdInjectionGuardChecker extends PhpDefaultTaintChecker {
  private sourceValues = new Map<PhpCommandNode, any>()

  constructor(resultManager: any) {
    super(resultManager)
    // The parent currently fixes its ID in its constructor; reload only this checker's rules.
    this.checkerId = CHECKER_ID
    this.checkerRuleConfigContent = {}
    this.loadRuleConfig(this)
    const configured = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink || []
    const defaults = PHP_COMMAND_SINKS.map((fsig) => ({
      fsig,
      args: fsig === 'pcntl_exec' ? ['0', '1'] : ['0'],
      attribute: 'CWE-78',
    }))
    this.checkerRuleConfigContent.sinks = {
      ...this.checkerRuleConfigContent.sinks,
      FuncCallTaintSink: [
        ...configured,
        ...defaults.filter((rule) => !configured.some((item: any) => item.fsig === rule.fsig)),
      ],
    }
    this.sourceScope = { complete: false, value: [], fillLineValues: [] }
    CommonUtil.initSourceScope(this.sourceScope, this.checkerRuleConfigContent.sources?.TaintSource)
  }

  prepareEntryPoints(analyzer: any): void {
    super.prepareEntryPoints(analyzer)
    if (Config.entryPointMode === 'ONLY_CUSTOM') return
    // The shared file-entrypoint helper excludes PHP. Keep this fallback local.
    for (const entry of Object.values(analyzer.fileManager || {}) as any[]) {
      const file = typeof entry === 'string' ? analyzer.symbolTable.get(entry) : entry
      const symbol = file?.ast?.node ? file : analyzer.symbolTable.get(file?.uuid)
      if (symbol?.ast?.node?.type !== 'CompileUnit') continue
      const ep = new EntryPoint(Constant.ENGIN_START_FILE_BEGIN)
      ep.scopeVal = symbol
      ep.entryPointSymVal = symbol
      ep.filePath = symbol.ast.node.loc?.sourcefile
      ep.attribute = 'PhpCommandFile'
      this.entryPoints.push(ep)
    }
  }

  triggerAtSymbolInterpretOfEntryPointBefore(analyzer: any, scope: any, node: any, state: any, info: any): void {
    this.sourceValues.clear()
    super.triggerAtSymbolInterpretOfEntryPointBefore(analyzer, scope, node, state, info)
  }

  triggerAtAssignment(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const value = info.rvalue
    if (!BasicRuleHandler.getPreprocessReady() || !node.right || !value?.taint?.isTaintedRec) return
    if (FindingUtil.getTrace(value, TAG).some((step: any) => step.tag === 'SOURCE: ')) {
      this.sourceValues.set(node.right, value)
    }
  }

  checkByNameAndClassMatch(
    node: any,
    fclos: any,
    callInfo: CallInfo | undefined,
    scope: any,
    state?: any
  ): boolean | undefined {
    const sink = getPhpCommandSink(node)
    if (!sink || !callInfo || isPhpCommandGuarded(node, sink)) return
    const rule = this.checkerRuleConfigContent.sinks.FuncCallTaintSink.find((item: any) => item.fsig === sink)
    if (!rule) return
    const args = BasicRuleHandler.prepareArgs(callInfo, fclos, rule)
    let fileNode = node
    while (fileNode.parent && fileNode.type !== 'CompileUnit') fileNode = fileNode.parent
    // Generic sanitizers (notably escapeshellcmd/addslashes) cannot prove command safety.
    const matches = SanitizerChecker.findTagAndMatchedSanitizer(node, fclos, args, scope, TAG, true, []) || []
    // A PHP branch union can retain its source trace without a direct tag-map
    // entry. Accept only an existing PHP source trace, never inferred taint.
    if (!matches.length) {
      const candidates = [...args, ...getPhpCommandOrigins(node, sink).map((origin) => this.sourceValues.get(origin))]
      for (const arg of new Set(candidates)) {
        if (arg?.taint?.isTaintedRec && FindingUtil.getTrace(arg, TAG).some((step: any) => step.tag === 'SOURCE: ')) {
          matches.push({ nd: arg })
        }
      }
    }
    for (const { nd } of matches || []) {
      const finding = this.buildTaintFinding(
        CHECKER_ID,
        this.desc || 'PHP OS command injection (CWE-78)',
        node,
        nd,
        fclos,
        TAG,
        `${sink}\nSINK Attribute: CWE-78`,
        [],
        // PHP file entrypoints have an ObjectValue module and no function frame.
        // Describe that real AST scope in the common reporting frame format.
        state?.callstack?.length ? state.callstack : [{ vtype: 'scope', qid: scope?.qid, ast: { node: fileNode } }],
        state?.callsites
      )
      if (!finding || !TaintOutputStrategy.isNewFinding(this.resultManager, finding)) continue
      this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
    }
    return true
  }
}

export = PhpCmdInjectionGuardChecker
