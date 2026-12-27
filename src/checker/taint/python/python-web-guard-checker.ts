import { analyzePythonWebGuards, DEFAULT_WEB_SINKS } from './python-web-guards'
import type { PythonNode, WebGuardFinding, WebSink } from './python-web-guards'

const Checker = require('../../common/checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const CHECKER_ID = 'taint_flow_python_web_guard'

/** Opt-in, self-contained UAST pass. No global sanitizers or core hooks. */
class PythonWebGuardChecker extends Checker {
  constructor(resultManager: any) {
    super(resultManager, CHECKER_ID)
  }

  getStrategyId(): string[] {
    return [TaintOutputStrategy.outputStrategyId]
  }

  triggerAtStartOfAnalyze(analyzer: any): void {
    if (analyzer.language && !['python', 'Python'].includes(analyzer.language)) return
    const files = new Map<string, PythonNode>()
    for (const [file, ast] of Object.entries(analyzer.pyAstParseManager || {})) {
      if ((ast as PythonNode)?.type === 'CompileUnit') files.set(file, ast as PythonNode)
    }
    // fileManager is also used by SDK consumers and portable AST tests.
    for (const [file, record] of Object.entries(analyzer.fileManager || {})) {
      const entry: any = typeof record === 'string' ? analyzer.symbolTable?.get(record) : record
      const ast = entry?.astNode || entry?.ast?.node
      if (ast?.type === 'CompileUnit' && !files.has(file)) files.set(file, ast)
    }
    const extra = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink
    const sinks = [...DEFAULT_WEB_SINKS]
    if (Array.isArray(extra)) {
      for (const rule of extra) {
        if (typeof rule?.fsig !== 'string' || !['CWE-89', 'CWE-1336', 'CWE-918'].includes(rule.cwe)) continue
        if (
          !Number.isInteger(rule.argumentIndex) ||
          rule.argumentIndex < 0 ||
          !Array.isArray(rule.argumentNames) ||
          !rule.argumentNames.every((name: unknown) => typeof name === 'string')
        )
          continue
        if (!sinks.some((sink) => sink.fsig === rule.fsig && sink.cwe === rule.cwe)) sinks.push(rule as WebSink)
      }
    }
    for (const [file, ast] of files) {
      for (const finding of analyzePythonWebGuards(ast, sinks)) this.emitFinding(file, finding)
    }
  }

  private emitFinding(file: string, finding: WebGuardFinding): void {
    const { node, source, sink, functionName } = finding
    const step = (item: PythonNode, tag: string) => ({
      node: item,
      tag,
      file,
      line: item.loc?.start?.line,
      affectedNodeName: item.name || sink.fsig,
    })
    const result = {
      type: CHECKER_ID,
      desc: `${sink.cwe}: untrusted Python web input reaches ${sink.fsig}`,
      node,
      sourcefile: file,
      line: node.loc?.start?.line,
      severity: 8,
      sinkRule: sink.fsig,
      sinkAttribute: [sink.cwe],
      issuecause: sink.cwe,
      entrypoint: { filePath: file, functionName, type: 'functionCall', attribute: 'HTTP' },
      sinkInfo: { fsig: sink.fsig, attribute: [sink.cwe], cwe: sink.cwe },
      trace: [step(source, 'SOURCE: '), step(node, 'SINK: ')],
      callstack: [],
    }
    if (TaintOutputStrategy.isNewFinding(this.resultManager, result))
      this.resultManager.newFinding(result, TaintOutputStrategy.outputStrategyId)
  }
}

export = PythonWebGuardChecker
