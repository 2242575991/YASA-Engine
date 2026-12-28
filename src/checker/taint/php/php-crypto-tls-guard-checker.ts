import type { IResultManager } from '../../../engine/analyzer/common/result-manager'
import {
  PHP_CRYPTO_TLS_CHECKER_ID,
  PhpCryptoTlsGuardScanner,
  loadPhpCryptoTlsPolicy,
  type PhpNode,
} from './php-crypto-tls-guards'

const Checker = require('../../common/checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')

/** Opt-in configuration checks, independent of the default PHP taint pack. */
class PhpCryptoTlsGuardChecker extends Checker {
  constructor(resultManager: IResultManager) {
    super(resultManager, PHP_CRYPTO_TLS_CHECKER_ID)
  }

  triggerAtStartOfAnalyze(analyzer: { fileManager: Record<string, { astNode?: PhpNode }> }): void {
    const policy = loadPhpCryptoTlsPolicy(this.checkerRuleConfigContent.phpCryptoTlsGuard)
    // Also serialize a valid empty SARIF report for a clean project.
    this.resultManager.getFindings()[TaintOutputStrategy.outputStrategyId] ||= []
    for (const file of Object.keys(analyzer.fileManager).sort()) {
      const root = analyzer.fileManager[file].astNode
      if (!root || root.type !== 'CompileUnit' || root.language !== 'php') continue
      for (const issue of new PhpCryptoTlsGuardScanner(policy).scan(root)) {
        this.resultManager.newFinding(
          {
            type: PHP_CRYPTO_TLS_CHECKER_ID,
            desc: `${issue.cwe}: ${issue.detail}`,
            node: issue.node,
            line: issue.node.loc?.start?.line,
            severity: 8,
            sinkAttribute: [issue.cwe],
            sinkInfo: { name: PHP_CRYPTO_TLS_CHECKER_ID, attribute: [issue.cwe] },
            trace: [
              { node: issue.node, file, line: issue.node.loc?.start?.line, tag: 'SINK: ', affectedNodeName: issue.cwe },
            ],
          },
          TaintOutputStrategy.outputStrategyId
        )
      }
    }
  }
}

export = PhpCryptoTlsGuardChecker
