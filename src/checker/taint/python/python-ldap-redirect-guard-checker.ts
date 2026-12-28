import {
  CHECKER_ID,
  DEFAULT_RULE,
  scanPythonLdapRedirect,
  type GuardSinkRule,
  type PythonNode,
} from './python-ldap-redirect-guards'

const Checker = require('../../common/checker')
const Config = require('../../../config')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const AstUtil = require('../../../util/ast-util')

/** Opt-in analysis over the engine's parsed UAST; shared execution stays untouched. */
class PythonLdapRedirectGuardChecker extends Checker {
  constructor(resultManager: unknown) {
    super(resultManager, CHECKER_ID)
    if (!Config.ruleConfigFile) {
      this.checkerRuleConfigContent = JSON.parse(JSON.stringify(DEFAULT_RULE))
    }
  }

  triggerAtStartOfAnalyze(analyzer: { fileManager?: Record<string, { astNode?: PythonNode }> }): void {
    if (Config.analyzer !== 'PythonAnalyzer') return
    const rules: GuardSinkRule[] = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink ?? []
    for (const [file, entry] of Object.entries(analyzer.fileManager ?? {})) {
      if (!file.endsWith('.py') || !entry.astNode) continue
      for (const { node, source, rule } of scanPythonLdapRedirect(entry.astNode, rules)) {
        const trace = (path: PythonNode, tag: string) => ({
          node: path,
          file: path.loc?.sourcefile ?? file,
          line: path.loc?.start?.line,
          tag,
          affectedNodeName: AstUtil.prettyPrint(path),
        })
        this.resultManager.newFinding(
          {
            type: CHECKER_ID,
            desc: `${rule.cwe}: untrusted Python ${rule.domain} argument`,
            severity: 8,
            node,
            sourcefile: file,
            sinkInfo: { sinkRule: rule.fsig, sinkAttribute: [rule.cwe, rule.domain] },
            trace: [trace(source, 'SOURCE: '), trace(node, 'SINK: ')],
            callstack: [],
          },
          TaintOutputStrategy.outputStrategyId
        )
      }
    }
  }
}

module.exports = PythonLdapRedirectGuardChecker
