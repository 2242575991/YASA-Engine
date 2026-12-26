import type { TaintFinding } from '../../../engine/analyzer/common/common-types'
import type { TraceItem } from '../../../util/finding-util'
import { analyzeJsXss, JS_XSS_CHECKER_ID } from './js-xss-guards'
import type { XssNode } from './js-xss-guards'

const Checker = require('../../common/checker')
const Config = require('../../../config')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const AstUtil = require('../../../util/ast-util')

interface XssAnalyzer {
  fileManager: Record<string, string | { astNode?: XssNode; ast?: { node?: XssNode } }>
  symbolTable?: { get: (key: string) => { ast?: { node?: XssNode } } | undefined }
  sourceCodeCache?: Map<string, string[]>
}

/** Opt-in CWE-79 analysis, isolated from shared checker packs and sanitizer machinery. */
class JsXssGuardChecker extends Checker {
  constructor(resultManager: unknown) {
    super(resultManager, JS_XSS_CHECKER_ID)
  }

  triggerAtStartOfAnalyze(analyzer: XssAnalyzer): void {
    if (Config.analyzer !== 'JavaScriptAnalyzer') return
    const seen = new Set<XssNode>()
    for (const [file, record] of Object.entries(analyzer.fileManager)) {
      const unit =
        typeof record === 'string' ? analyzer.symbolTable?.get(record)?.ast?.node : record?.astNode || record?.ast?.node
      if (!unit || seen.has(unit) || unit.type !== 'CompileUnit' || unit.language !== 'javascript') continue
      seen.add(unit)
      const sourceText = analyzer.sourceCodeCache?.get(file)?.join('\n')
      for (const issue of analyzeJsXss(unit, this.checkerRuleConfigContent, sourceText)) {
        const trace = (node: XssNode, tag: string): TraceItem => ({
          node,
          file: node.loc?.sourcefile || file,
          line: node.loc?.start?.line,
          tag,
          affectedNodeName: AstUtil.prettyPrint(node),
        })
        const finding: TaintFinding = {
          type: JS_XSS_CHECKER_ID,
          subtype: 'CWE-79',
          desc: `CWE-79: Unescaped input reaches HTML sink ${issue.sink}`,
          sourcefile: issue.node.loc?.sourcefile || file,
          node: issue.node,
          severity: 7,
          sinkRule: issue.sink,
          sinkAttribute: ['CWE-79'],
          sinkInfo: { checkerId: JS_XSS_CHECKER_ID, sinkRule: issue.sink, sinkAttribute: ['CWE-79'] },
          trace: [
            trace(issue.source, 'SOURCE: '),
            ...issue.via.map((node) => trace(node, 'Var Pass: ')),
            trace(issue.node, 'SINK: '),
          ],
        }
        this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
      }
    }
  }
}

export = JsXssGuardChecker
