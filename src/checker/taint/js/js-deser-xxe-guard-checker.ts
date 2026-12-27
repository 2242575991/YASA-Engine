import * as fs from 'fs'
import * as crypto from 'crypto'
import { pathToFileURL } from 'url'
import type * as ts from 'typescript'
import type { IResultManager } from '../../../engine/analyzer/common/result-manager'
import type { GuardFinding, GuardConfig } from './js-deser-xxe-guards'
import { analyzeGuardSource, CHECKER_ID, DEFAULT_RULE_CONFIG } from './js-deser-xxe-guards'

const Checker = require('../../common/checker')
const Config = require('../../../config')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')

interface AnalyzerFiles {
  fileManager?: Record<string, unknown>
  sourceCodeCache?: Map<string, string[]>
}

/** Opt-in local AST flow checker; uses the analyzer's file set and SARIF writer. */
class JsDeserXxeGuardChecker extends Checker {
  constructor(resultManager: IResultManager) {
    super(resultManager, CHECKER_ID)
  }

  getStrategyId(): string[] {
    return [TaintOutputStrategy.outputStrategyId]
  }

  triggerAtStartOfAnalyze(analyzer: AnalyzerFiles): void {
    if (Config.analyzer !== 'JavaScriptAnalyzer') return
    const rules: GuardConfig = this.checkerRuleConfigContent.deserXxeGuard ?? DEFAULT_RULE_CONFIG[0].deserXxeGuard
    for (const filename of Object.keys(analyzer.fileManager ?? {}).sort()) {
      if (!/\.[cm]?[jt]sx?$/i.test(filename)) continue
      const cached = analyzer.sourceCodeCache?.get(filename)
      const source = cached ? cached.join('\n') : fs.readFileSync(filename, 'utf8')
      const tracePath = this.tracePath(filename)
      analyzer.sourceCodeCache?.set(tracePath, cached ?? source.split('\n'))
      const { file, findings } = analyzeGuardSource(source, filename, rules)
      for (const finding of findings) this.report(filename, file, finding)
    }
  }

  private report(filename: string, file: ts.SourceFile, finding: GuardFinding): void {
    const uri = pathToFileURL(filename).href
    const toNode = (node: ts.Node) => {
      const start = file.getLineAndCharacterOfPosition(node.getStart(file))
      const end = file.getLineAndCharacterOfPosition(node.getEnd())
      return {
        type: 'FunctionCall',
        loc: {
          sourcefile: uri,
          start: { line: start.line + 1, column: start.character + 1 },
          end: { line: end.line + 1, column: end.character + 1 },
        },
        _prettyPrint: node.getText(file),
        _meta: {
          nodehash: crypto
            .createHash('sha256')
            .update(`${CHECKER_ID}:${filename}:${node.getStart(file)}:${node.getEnd()}`)
            .digest('hex'),
        },
      }
    }
    const source = toNode(finding.source)
    const sink = toNode(finding.node)
    this.resultManager.newFinding(
      {
        type: CHECKER_ID,
        checkerId: CHECKER_ID,
        desc: `${finding.cwe}: ${finding.reason} (${finding.call})`,
        severity: 8,
        sourcefile: uri,
        node: sink,
        sinkAttribute: [finding.cwe],
        sinkInfo: { checkerId: CHECKER_ID, cwe: finding.cwe, kind: finding.kind, fsig: finding.call },
        trace: [
          {
            tag: 'SOURCE: ',
            node: source,
            file: this.tracePath(filename),
            line: source.loc.start.line,
            affectedNodeName: finding.source.getText(file),
          },
          {
            tag: 'SINK: ',
            node: sink,
            file: this.tracePath(filename),
            line: sink.loc.start.line,
            affectedNodeName: finding.call,
          },
        ],
      },
      TaintOutputStrategy.outputStrategyId
    )
  }

  private tracePath(filename: string): string {
    // The shared trace writer expects a URI path and strips literal project
    // prefixes. An equivalent percent-encoded directory keeps it absolute.
    return pathToFileURL(filename).pathname.replace(
      /\/([A-Za-z0-9])([^/:]*\/)/,
      (_match, first: string, rest: string) => `/%${first.charCodeAt(0).toString(16).toUpperCase()}${rest}`
    )
  }
}

module.exports = JsDeserXxeGuardChecker
