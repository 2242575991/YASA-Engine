import { analyzePythonPathGuards, DEFAULT_PATH_SINKS } from './python-path-traversal-guards'
import type { PathGuardFinding, PathSink, PythonNode } from './python-path-traversal-guards'

const Checker = require('../../common/checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const CHECKER_ID = 'taint_flow_python_path_traversal_guard'

/** Opt-in file-level pass, independent of shared taint tags and checker packs. */
class PythonPathTraversalGuardChecker extends Checker {
  constructor(resultManager: any) {
    super(resultManager, CHECKER_ID)
  }

  getStrategyId(): string[] {
    return [TaintOutputStrategy.outputStrategyId]
  }

  triggerAtStartOfAnalyze(analyzer: any): void {
    if (analyzer.language && !['python', 'Python'].includes(analyzer.language)) return
    const files = new Map<string, PythonNode>()
    for (const [file, ast] of Object.entries(analyzer.pyAstParseManager || {}))
      if ((ast as PythonNode)?.type === 'CompileUnit') files.set(file, ast as PythonNode)
    for (const [file, record] of Object.entries(analyzer.fileManager || {})) {
      const entry: any = typeof record === 'string' ? analyzer.symbolTable?.get(record) : record
      const ast = entry?.astNode || entry?.ast?.node
      if (ast?.type === 'CompileUnit' && !files.has(file)) files.set(file, ast)
    }
    const sinks = [...DEFAULT_PATH_SINKS]
    const configured = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink
    if (Array.isArray(configured)) {
      for (const rule of configured) {
        if (
          typeof rule?.fsig !== 'string' ||
          rule.cwe !== 'CWE-22' ||
          !Array.isArray(rule.argumentIndexes) ||
          !rule.argumentIndexes.every((n: unknown) => Number.isInteger(n) && Number(n) >= 0) ||
          !Array.isArray(rule.argumentNames) ||
          !rule.argumentNames.every((n: unknown) => typeof n === 'string') ||
          (rule.archive !== undefined && !['tar', 'zip'].includes(rule.archive)) ||
          (rule.receiver !== undefined && typeof rule.receiver !== 'boolean') ||
          (rule.directory !== undefined && typeof rule.directory !== 'boolean')
        )
          continue
        if (!sinks.some((sink) => sink.fsig === rule.fsig)) sinks.push(rule as PathSink)
      }
    }
    for (const [file, ast] of files)
      for (const finding of analyzePythonPathGuards(ast, sinks)) this.emitFinding(file, finding)
  }

  private emitFinding(file: string, finding: PathGuardFinding): void {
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
      desc: `CWE-22: untrusted Python path or archive member reaches ${sink.fsig}`,
      node,
      sourcefile: file,
      line: node.loc?.start?.line,
      severity: 8,
      sinkRule: sink.fsig,
      sinkAttribute: ['CWE-22'],
      issuecause: 'CWE-22',
      entrypoint: { filePath: file, functionName, type: 'functionCall', attribute: 'PATH' },
      sinkInfo: { fsig: sink.fsig, attribute: ['CWE-22'], cwe: 'CWE-22' },
      trace: [step(source, 'SOURCE: '), step(node, 'SINK: ')],
      callstack: [],
    }
    if (TaintOutputStrategy.isNewFinding(this.resultManager, result))
      this.resultManager.newFinding(result, TaintOutputStrategy.outputStrategyId)
  }
}

export = PythonPathTraversalGuardChecker
