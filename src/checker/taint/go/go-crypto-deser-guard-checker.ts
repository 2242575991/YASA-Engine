import type { GoNode, GoCryptoDeserPolicy } from './go-crypto-deser-guards'
import { GO_CRYPTO_DESER_CHECKER_ID, getGoCryptoDeserPolicy, scanGoCryptoDeser } from './go-crypto-deser-guards'

const Checker = require('../../common/checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')

/** Opt-in local policy checker. It consumes parsed Go UAST without changing shared taint rules. */
class GoCryptoDeserGuardChecker extends Checker {
  private readonly policy: GoCryptoDeserPolicy

  private readonly scanned = new WeakSet<object>()

  constructor(resultManager: unknown) {
    super(resultManager, GO_CRYPTO_DESER_CHECKER_ID)
    this.policy = getGoCryptoDeserPolicy(this.checkerRuleConfigContent.goCryptoDeserGuard)
  }

  getStrategyId(): string[] {
    return [TaintOutputStrategy.outputStrategyId]
  }

  // Single-file Go preprocessing does not populate fileManager. The compile-unit
  // hook also sees the original UAST before the interpreter decorates it.
  triggerAtCompileUnit(_analyzer: unknown, _scope: unknown, unit: GoNode): void {
    this.scanUnit(unit)
  }

  triggerAtStartOfAnalyze(analyzer: {
    fileManager?: Record<string, { astNode?: GoNode } | string>
    symbolTable?: { get(key: string): { astNode?: GoNode } | undefined }
  }): void {
    for (const [filename, entry] of Object.entries(analyzer.fileManager || {}).sort(([a], [b]) => a.localeCompare(b))) {
      if (!filename.endsWith('.go')) continue
      const value = typeof entry === 'string' ? analyzer.symbolTable?.get(entry) : entry
      const unit = value?.astNode
      if (unit) this.scanUnit(unit)
    }
  }

  private scanUnit(unit: GoNode): void {
    if (unit.type !== 'CompileUnit' || this.scanned.has(unit)) return
    this.scanned.add(unit)
    for (const diagnostic of scanGoCryptoDeser(unit, this.policy)) {
      const { node, source, cwe, rule, message } = diagnostic
      const trace = [
        ...(source?.loc
          ? [{ node: source, file: source.loc.sourcefile, line: source.loc.start.line, tag: 'SOURCE: ' }]
          : []),
        { node, file: node.loc!.sourcefile, line: node.loc!.start.line, tag: 'SINK: ' },
      ]
      this.resultManager.newFinding(
        {
          type: GO_CRYPTO_DESER_CHECKER_ID,
          subtype: cwe,
          issue: cwe,
          issuecause: rule,
          desc: message,
          node,
          line: node.loc!.start.line,
          sourcefile: node.loc!.sourcefile,
          severity: cwe === 'CWE-502' ? 8 : 6,
          entrypoint: {
            attribute: 'go-crypto-deser-local-policy',
            filePath: node.loc!.sourcefile,
            functionName: '<local-policy>',
          },
          sinkRule: rule,
          sinkInfo: { sinkRule: rule, checkerId: GO_CRYPTO_DESER_CHECKER_ID, cwe },
          trace,
          callstack: [],
        },
        TaintOutputStrategy.outputStrategyId
      )
    }
  }
}

module.exports = GoCryptoDeserGuardChecker
