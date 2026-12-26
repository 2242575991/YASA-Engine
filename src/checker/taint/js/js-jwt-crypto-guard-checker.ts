import * as fs from 'fs'
import type { Node } from '@babel/types'
import type { IResultManager } from '../../../engine/analyzer/common/result-manager'
import { analyzeJwtCrypto, CHECKER_ID, DEFAULT_GUARD_RULES, type GuardRule } from './js-jwt-crypto-guards'

const Checker = require('../../common/checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const { handleException } = require('../../../engine/analyzer/common/exception-handler')

interface AnalyzerSources {
  options?: { language?: string }
  sourceCodeCache?: Map<string, string[]>
  fileManager?: Record<string, unknown>
}

class JsJwtCryptoGuardChecker extends Checker {
  constructor(resultManager: IResultManager) {
    super(resultManager, CHECKER_ID)
    if (!Array.isArray(this.checkerRuleConfigContent.sinks?.FuncCallTaintSink)) {
      this.checkerRuleConfigContent.sinks = { FuncCallTaintSink: DEFAULT_GUARD_RULES }
    }
  }

  getStrategyId(): string[] {
    return [TaintOutputStrategy.outputStrategyId]
  }

  triggerAtStartOfAnalyze(analyzer: AnalyzerSources): void {
    if (analyzer.options?.language && !['javascript', 'typescript', 'js', 'ts'].includes(analyzer.options.language))
      return
    const files = new Set([...Object.keys(analyzer.fileManager || {}), ...(analyzer.sourceCodeCache?.keys() || [])])
    const rules = this.checkerRuleConfigContent.sinks.FuncCallTaintSink as GuardRule[]
    for (const filename of files) {
      if (!/\.[cm]?[jt]sx?$/.test(filename)) continue
      try {
        const lines = analyzer.sourceCodeCache?.get(filename)
        const source = lines ? lines.join('\n') : fs.readFileSync(filename, 'utf8')
        for (const issue of analyzeJwtCrypto(source, filename, rules)) {
          const snapshot = (node: Node) => ({
            type: node.type,
            loc: { sourcefile: filename, start: node.loc?.start, end: node.loc?.end },
            _meta: { nodehash: `${CHECKER_ID}:${filename}:${node.start}:${node.end}` },
            _prettyPrint: source.slice(node.start ?? 0, node.end ?? 0),
          })
          const node = snapshot(issue.node)
          const trace = []
          if (issue.source)
            trace.push({
              file: filename,
              line: issue.source.loc?.start.line,
              tag: 'SOURCE: ',
              node: snapshot(issue.source),
              affectedNodeName: 'untrusted input',
            })
          trace.push({
            file: filename,
            line: node.loc.start?.line,
            tag: 'SINK: ',
            node,
            affectedNodeName: issue.rule.fsig,
          })
          this.resultManager.newFinding(
            {
              type: CHECKER_ID,
              subtype: issue.rule.kind,
              desc: `${issue.rule.cwe}: ${issue.rule.message}`,
              sourcefile: filename,
              node,
              line: node.loc.start?.line,
              ruleName: issue.rule.fsig,
              severity: 8,
              sinkInfo: { fsig: issue.rule.fsig, cwe: issue.rule.cwe, checkerId: CHECKER_ID },
              trace,
              matchedSanitizerTags: [],
            },
            TaintOutputStrategy.outputStrategyId
          )
        }
      } catch (error) {
        handleException(
          error,
          `${CHECKER_ID}: failed to analyze ${filename}`,
          `${CHECKER_ID}: failed to analyze ${filename}`
        )
      }
    }
  }
}

module.exports = JsJwtCryptoGuardChecker
