import * as fs from 'fs'
import { createHash } from 'crypto'
import type * as t from '@babel/types'
import { analyzeGuards, type GuardRules } from './js-ssti-redirect-guards'

const Checker = require('../../common/checker')
const Config = require('../../../config')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const logger = require('../../../util/logger')(__filename)

const CHECKER_ID = 'taint_flow_js_ssti_redirect_guard'

// Keep this literal identical to the example file; a regression test enforces parity.
const DEFAULT_RULE_CONFIG = [
  {
    checkerIds: [CHECKER_ID],
    sources: {
      TaintSource: [
        { path: 'req.query' },
        { path: 'req.body' },
        { path: 'req.params' },
        { path: 'req.headers' },
        { path: 'request.query' },
        { path: 'request.body' },
        { path: 'request.params' },
        { path: 'request.headers' },
        { path: 'ctx.query' },
        { path: 'ctx.params' },
        { path: 'ctx.request.query' },
        { path: 'ctx.request.body' },
        { path: 'this.ctx.query' },
        { path: 'this.ctx.request.body' },
      ],
    },
    sinks: {
      FuncCallTaintSink: [
        { fsig: 'ejs.render', args: ['0'], attribute: 'CWE-1336', guard: 'template' },
        { fsig: 'pug.render', args: ['0'], attribute: 'CWE-1336', guard: 'template' },
        { fsig: 'handlebars.compile', args: ['0'], attribute: 'CWE-1336', guard: 'template' },
        { fsig: 'nunjucks.renderString', args: ['0'], attribute: 'CWE-1336', guard: 'template' },
        { fsig: 'lodash.template', args: ['0'], attribute: 'CWE-1336', guard: 'template' },
        { fsig: '_.template', args: ['0'], attribute: 'CWE-1336', guard: 'template' },
        { fsig: 'doT.template', args: ['0'], attribute: 'CWE-1336', guard: 'template' },
        { fsig: 'vm.runInNewContext', args: ['0'], attribute: 'CWE-94', guard: 'code' },
        { fsig: 'vm.runInContext', args: ['0'], attribute: 'CWE-94', guard: 'code' },
        { fsig: 'Function', args: ['*'], attribute: 'CWE-94', guard: 'code' },
        { fsig: 'res.redirect', args: ['redirect'], attribute: 'CWE-601', guard: 'redirect' },
        { fsig: 'ctx.redirect', args: ['redirect'], attribute: 'CWE-601', guard: 'redirect' },
        { fsig: 'reply.redirect', args: ['redirect'], attribute: 'CWE-601', guard: 'redirect' },
        { fsig: 'res.location', args: ['0'], attribute: 'CWE-601', guard: 'redirect' },
        { fsig: 'res.setHeader', args: ['1'], attribute: 'CWE-601', guard: 'header' },
        { fsig: 'res.header', args: ['1'], attribute: 'CWE-601', guard: 'header' },
      ],
    },
  },
] satisfies Array<GuardRules & { checkerIds: string[] }>

class JsSstiRedirectGuardChecker extends Checker {
  constructor(resultManager: any) {
    super(resultManager, CHECKER_ID)
    if (!Config.ruleConfigFile) this.checkerRuleConfigContent = JSON.parse(JSON.stringify(DEFAULT_RULE_CONFIG[0]))
  }

  triggerAtStartOfAnalyze(analyzer: { fileManager?: Record<string, unknown> }): void {
    if (Config.analyzer !== 'JavaScriptAnalyzer') return
    const rules = this.checkerRuleConfigContent as GuardRules
    if (!rules.sources?.TaintSource || !rules.sinks?.FuncCallTaintSink) return
    for (const filename of Object.keys(analyzer.fileManager || {}).sort()) {
      if (!/\.[cm]?[jt]sx?$/i.test(filename)) continue
      const code = fs.readFileSync(filename, 'utf8')
      let findings
      try {
        findings = analyzeGuards(code, rules)
      } catch (error) {
        // A parse failure must remain visible rather than silently claiming a clean scan.
        logger.warn(`[${CHECKER_ID}] unable to parse ${filename}: ${String(error)}`)
        continue
      }
      const outputNode = (node: t.Node) => ({
        type: 'Identifier',
        name: code.slice(node.start ?? 0, node.end ?? 0),
        _prettyPrint: code.slice(node.start ?? 0, node.end ?? 0),
        loc: { sourcefile: filename, start: node.loc?.start, end: node.loc?.end },
        _meta: { nodehash: createHash('sha256').update(`${filename}:${node.start}:${node.end}`).digest('hex') },
      })
      for (const { node, source, rule } of findings) {
        const sinkNode = outputNode(node)
        const sourceNode = outputNode(source)
        this.resultManager.newFinding(
          {
            type: CHECKER_ID,
            desc: `${rule.attribute}: untrusted input reaches ${rule.fsig}`,
            severity: 8,
            node: sinkNode,
            sourcefile: filename,
            ruleName: rule.fsig,
            sinkAttribute: [rule.attribute],
            sinkInfo: { sinkRule: rule.fsig, sinkAttribute: [rule.attribute] },
            trace: [
              {
                tag: 'SOURCE: ',
                file: filename,
                line: source.loc?.start.line,
                node: sourceNode,
                affectedNodeName: sourceNode.name,
              },
              {
                tag: 'SINK: ',
                file: filename,
                line: node.loc?.start.line,
                node: sinkNode,
                affectedNodeName: rule.fsig,
              },
            ],
            matchedSanitizerTags: [],
            callstack: [],
          },
          TaintOutputStrategy.outputStrategyId
        )
      }
    }
  }
}

module.exports = JsSstiRedirectGuardChecker
module.exports.DEFAULT_RULE_CONFIG = DEFAULT_RULE_CONFIG
module.exports.CHECKER_ID = CHECKER_ID
