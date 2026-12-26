import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import { PhpXxeGuardIndex } from './php-xxe-guards'

const PhpDefaultTaintChecker = require('./php-default-taint-checker')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const Config = require('../../../config')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Constant = require('../../../util/constant')
const FindingUtil = require('../../../util/finding-util')
const SourceLine = require('../../../engine/analyzer/common/source-line')
const AstUtil = require('../../../util/ast-util')
const CurrentEntryPoint = require('../../../engine/analyzer/common/entrypoint/current-entrypoint')
const { addMatchedSinkCount } = require('../common-kit/sink-util')

const CHECKER_ID = 'taint_flow_php_xxe_guard'
const TAG = 'PHP_INPUT'

/** Opt-in CWE-611 checker reusing PHP source, entrypoint and trace handling. */
class PhpXxeGuardChecker extends PhpDefaultTaintChecker {
  private guardIndexes = new WeakMap<object, PhpXxeGuardIndex>()

  /** The base constructor dispatches here before loading sources or sink rules. */
  loadRuleConfig(checker: any): void {
    checker.checkerId = CHECKER_ID
    super.loadRuleConfig(checker)
    if (!checker.checkerRuleConfigContent.sinks?.FuncCallTaintSink?.length) {
      checker.checkerRuleConfigContent.sinks = {
        FuncCallTaintSink: [
          { fsig: 'loadXML', calleeType: 'DOMDocument', args: ['0'], attribute: 'PhpXXE' },
          { fsig: 'load', calleeType: 'DOMDocument', args: ['0'], attribute: 'PhpXXE' },
          { fsig: 'simplexml_load_string', args: ['0'], attribute: 'PhpXXE' },
          { fsig: 'simplexml_load_file', args: ['0'], attribute: 'PhpXXE' },
          { fsig: 'SimpleXMLElement', calleeType: 'SimpleXMLElement', args: ['0'], attribute: 'PhpXXE' },
          { fsig: 'XML', calleeType: 'XMLReader', args: ['0'], attribute: 'PhpXXE' },
          { fsig: 'open', calleeType: 'XMLReader', args: ['0'], attribute: 'PhpXXE' },
          { fsig: 'xml_parse', args: ['1'], attribute: 'PhpXXE' },
        ],
      }
    }
  }

  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any): void {
    this.guardIndexes = new WeakMap()
    super.triggerAtStartOfAnalyze(analyzer, scope, node, state, info)
  }

  prepareEntryPoints(analyzer: any): void {
    super.prepareEntryPoints(analyzer)
    if (Config.entryPointMode !== 'ONLY_CUSTOM' && this.entryPoints.length === 0) {
      for (const [filename, record] of Object.entries(analyzer.fileManager || {})) {
        const file = analyzer.symbolTable.get((record as any).uuid)
        if (file?.ast?.node?.type !== 'CompileUnit') continue
        const entry = new EntryPoint(Constant.ENGIN_START_FILE_BEGIN)
        entry.scopeVal = file
        entry.entryPointSymVal = file
        entry.filePath = filename
        entry.attribute = 'PhpXxeFile'
        this.entryPoints.push(entry)
      }
    }
  }

  triggerAtSymbolInterpretOfEntryPointBefore(analyzer: any, scope: any, node: any, state: any, info: any): void {
    // PHP's control-transfer flags live on the analyzer. Each independent entry
    // must start clean, including when a previous file contains a throw guard.
    analyzer._breakSignal = false
    analyzer._throwSignal = false
    analyzer._continueSignal = false
    super.triggerAtSymbolInterpretOfEntryPointBefore(analyzer, scope, node, state, info)
  }

  /** Keep real PHP traces, including file entries with no Java-style call frames. */
  buildTaintFindingDetail(finding: any): any {
    const trace = FindingUtil.getTrace(finding.nd, finding.kind)
    const sourceIndex = trace.findIndex((item: any) => item.tag === 'SOURCE: ')
    if (sourceIndex < 0) return null
    const source = trace[sourceIndex]
    const owner = CurrentEntryPoint.getEntryPointOwnerKey()
    if (source.source_owner_ep && owner && source.source_owner_ep !== owner) return null
    const sink = SourceLine.getNodeTrace(finding.fclos, finding.node)
    if (!sink?.node?.loc?.sourcefile && !sink?.file) return null
    sink.tag = 'SINK: '
    sink.affectedNodeName = AstUtil.prettyPrint(finding.node.callee)
    finding.trace = [
      source,
      ...trace.slice(sourceIndex + 1).filter((item: any) => !['SOURCE: ', 'SINK: ', 'Field: '].includes(item.tag)),
      sink,
    ]
    finding.sinkRule = finding.ruleName.split('\n')[0]
    finding.sinkAttribute = ['PhpXXE', 'CWE-611']
    finding.sinkInfo = { sinkRule: finding.sinkRule, sinkAttribute: finding.sinkAttribute }
    const entry = CurrentEntryPoint.getCurrentEntryPoint()
    finding.entrypoint = entry
      ? { type: entry.type, filePath: entry.filePath, functionName: entry.functionName, attribute: entry.attribute }
      : undefined
    finding.entrypointLoc = entry?.entryPointSymVal?.ast?.node?.loc
    return finding
  }

  checkByNameAndClassMatch(
    node: any,
    fclos: any,
    callInfo: CallInfo | undefined,
    scope: any,
    state?: any
  ): boolean | undefined {
    if (!node || !callInfo) return
    let root = node
    while (root.parent) root = root.parent
    // Annotated analyzer ASTs have parents; direct hook callers can supply a scope.
    if (root === node) root = scope?.ast?.fdef || scope?.ast?.node || node
    let index = this.guardIndexes.get(root)
    if (!index) {
      index = new PhpXxeGuardIndex(root)
      this.guardIndexes.set(root, index)
    }
    const assessment = index.assessments.get(node)
    if (!assessment || assessment.suppressed) return
    const { sink } = assessment
    const rule = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink?.find(
      (candidate: any) =>
        String(candidate.fsig).toLowerCase() === sink.fsig.toLowerCase() &&
        (!candidate.calleeType || String(candidate.calleeType).toLowerCase() === sink.calleeType?.toLowerCase())
    )
    if (!rule) return
    addMatchedSinkCount(1)
    const args = callInfo.callArgs?.args || []
    const named = args.find((arg) => arg.name === sink.inputName)
    const input = named || args.find((arg) => arg.index === sink.inputIndex && !arg.name)
    if (!input) return
    // Generic sanitizers cannot override parser flags, object properties or loader order.
    const matches = SanitizerChecker.findTagAndMatchedSanitizer(node, fclos, [input.value], scope, TAG, true, [])
    for (const { nd } of matches || []) {
      const finding = this.buildTaintFinding(
        CHECKER_ID,
        `CWE-611: untrusted XML reaches ${sink.calleeType ? `${sink.calleeType}::` : ''}${sink.fsig}; ${assessment.reasons.join('; ')}`,
        node,
        nd,
        fclos,
        TAG,
        `${sink.fsig}\nSINK Attribute: PhpXXE,CWE-611`,
        [],
        state?.callstack,
        state?.callsites
      )
      if (!finding) continue
      finding.sourcefile = node.loc?.sourcefile
      finding.severity = 8
      finding.advice =
        'Reject DOCTYPE and ENTITY declarations, disable external entity resolution, and avoid LIBXML_NOENT/DTDLOAD/DTDVALID.'
      if (TaintOutputStrategy.isNewFinding(this.resultManager, finding))
        this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
    }
    return true
  }
}

module.exports = PhpXxeGuardChecker
