const _ = require('lodash')
const Uuid = require('node-uuid')
const Config = require('../../../config')
const LocationUtil = require('../util/location-util')
const AstUtil = require('../../../util/ast-util')
const SourceUtil = require('../../taint/common-kit/source-util')
const EntrypointUtil = require('../util/entrypoint-util')
const FindingUtil = require('../../../util/finding-util')
const SourceLine = require('../../../engine/analyzer/common/source-line')
const BasicRuleHandler = require('../../common/rules-basic-handler')
const TaintChecker = require('../../taint/taint-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const InteractiveOutputStrategy = require('../../common/output/interactive-output-strategy')

const TaintName = 'ANTQL'

/**
 *
 */
class AntQLHasFlow extends TaintChecker {
  mng: any

  kit: any

  status: boolean

  output: any

  alreadyExecutedEntries: Map<string, any>

  sourceLocs: string[]

  sinkLocs: string[]

  sourceSymbol: Record<string, any>

  sourceTag: Record<string, string>

  sinkSymbol: Record<string, any>

  /**
   *
   * @param mng
   */
  constructor(mng: any) {
    super(mng, 'antql_hasflow')
    this.mng = mng
    this.kit = mng?.kit
    this.status = false
    this.output = {}
    this.alreadyExecutedEntries = new Map()
    this.sourceLocs = []
    this.sinkLocs = []
    this.sourceSymbol = {}
    this.sourceTag = {}
    this.sinkSymbol = {}
  }

  /**
   * 配置输出策略
   */
  getStrategyId(): string[] {
    return [InteractiveOutputStrategy.outputStrategyId, TaintOutputStrategy.outputStrategyId]
  }

  /**
   * 处理输入，0 = source，1 = sink
   * @param args
   */
  handleInput(args: any[]): void {
    if (!Array.isArray(args) || args.length !== 2 || typeof args[0] !== 'string' || typeof args[1] !== 'string') {
      this.status = false
      return
    }
    this.sourceLocs = args[0].split(',').filter(Boolean)
    this.sinkLocs = args[1].split(',').filter(Boolean)

    this.sourceSymbol = {}
    for (const sourceLoc of this.sourceLocs) {
      this.sourceSymbol[sourceLoc] = ''
    }

    this.sourceTag = {}
    for (const sourceLoc of this.sourceLocs) {
      this.sourceTag[sourceLoc] = ''
    }

    this.sinkSymbol = {}
    for (const sinkLoc of this.sinkLocs) {
      this.sinkSymbol[sinkLoc] = ''
    }
    this.output = {}
    this.status = true
  }

  /**
   * 清除每个entrypoint的缓存信息
   */
  triggerAtSymbolInterpretOfEntryPointBefore(analyzer: any, scope: any, node: any, state: any, info: any): void {
    void analyzer
    void scope
    void node
    void state
    void info
    if (this.status) {
      this.refreshCtx()
    }
  }

  /**
   *
   */
  refreshCtx(): void {
    if (!this.sourceSymbol) return
    for (const sourceLoc of Object.keys(this.sourceSymbol)) {
      const symbol = this.sourceSymbol[sourceLoc]
      if (symbol && symbol !== '') {
        symbol.taint?.clear?.()
        if (typeof symbol === 'object') {
          symbol.value = {}
        }
      }
      this.sourceSymbol[sourceLoc] = ''
      this.sourceTag[sourceLoc] = ''
    }
  }

  /**
   * 处理输出
   */
  handleOutput(success?: any, message?: any, body?: any): void {
    void success
    void message
    void body
    this.status = false
    this.refreshCtx()
  }

  /**
   * 通过callgraph获取entrypoint
   */
  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any): void {
    void scope
    void node
    void state
    void info
    if (!this.status || !analyzer) {
      return
    }
    analyzer.entryPoints = []
    const fullCallGraphFileEntryPoint = require('../../common/full-callgraph-file-entrypoint')
    const fullCallGraphEntrypoint = fullCallGraphFileEntryPoint.getEntryPointsUsingCallGraphByLoc(
      LocationUtil.convertQLLocationStringListToUastLocation(this.sourceLocs, Config.prefixPath),
      analyzer.ainfo?.callgraph,
      analyzer.fileManager,
      analyzer
    )
    const uniqueEntries = EntrypointUtil.mergeEntryPoints(fullCallGraphEntrypoint, analyzer.entryPoints)
    analyzer.entryPoints = Array.from(uniqueEntries.values())
    this.refreshCtx()
  }

  /**
   *
   */
  triggerAtEndOfNode(analyzer: any, scope: any, node: any, state: any, info: any): void {
    void analyzer
    if (!this.status || !info) {
      return
    }
    this.checkIsSource(node, info.val, scope, state)
    this.checkIsSink(node, info.val, scope, state)
  }

  /**
   *
   */
  markTaintSource(unit: any, { node, kind }: { node: any; kind: string }): void {
    if (!unit?.taint) return
    SourceUtil.setTaint(unit, kind)
    const existingTrace = unit.taint.getFirstTrace?.()
    if (
      existingTrace &&
      Array.isArray(existingTrace) &&
      (existingTrace[0]?.tag !== 'SOURCE: ' ||
        (typeof existingTrace[0]?.str === 'string' && !existingTrace[0].str.includes('SOURCE: ')))
    ) {
      unit.taint.clearTrace?.()
    } else {
      const startLine = node?.loc?.start?.line
      const endLine = node?.loc?.end?.line
      const tline =
        typeof startLine === 'number' && typeof endLine === 'number' && startLine !== endLine
          ? _.range(startLine, endLine + 1)
          : startLine
      const trace = {
        file: node?.loc?.sourcefile,
        line: tline,
        node,
        tag: 'SOURCE: ',
        affectedNodeName: AstUtil.prettyPrint(node),
      }

      unit.taint.addTraceToAllTags?.(trace)
    }
  }

  /**
   * 判断source
   */
  checkIsSource(node: any, res: any, scope: any, info: any): void {
    void scope
    void info
    if (!res?.taint) return
    const nodeLoc = LocationUtil.findUastLocationInList(node?.loc, this.sourceLocs, Config.prefixPath)
    if (nodeLoc && this.sourceSymbol[nodeLoc] === '') {
      const sourceTag = `${TaintName}_${Uuid.v4()}`
      this.markTaintSource(res, { node, kind: sourceTag })

      this.sourceSymbol[nodeLoc] = res
      this.sourceTag[nodeLoc] = sourceTag
    }
  }

  /**
   * 判断taint
   */
  checkIsSink(node: any, res: any, scope: any, info: any): void {
    void scope
    if (!res) return
    const nodeLoc = LocationUtil.findUastLocationInList(node?.loc, this.sinkLocs, Config.prefixPath)
    if (nodeLoc) {
      const callstack = Array.isArray(info?.callstack) ? info.callstack : []
      const fclos = callstack.length > 0 ? callstack[callstack.length - 1] : undefined
      for (const sourceLoc of Object.keys(this.sourceTag)) {
        const tag = this.sourceTag[sourceLoc]
        if (!tag) {
          continue
        }
        const sourceNodes = AstUtil.findTag(res, tag, true)
        if (!sourceNodes) {
          continue
        }
        for (const sourceNode of sourceNodes) {
          this.addQLFinding(node, nodeLoc, sourceNode, sourceLoc, fclos, tag)
        }
      }
    }
  }

  /**
   *
   */
  addQLFinding(
    currentNode: any,
    currentNodeLoc: string,
    sourceNode: any,
    sourceLoc: string,
    fclos: any,
    tag: string
  ): any {
    const finding = BasicRuleHandler.getFinding(this.getCheckerId(), this.desc, currentNode)
    if (finding && sourceNode?.taint?.isTaintedRec) {
      const sourceTrace = FindingUtil.getTrace(sourceNode, tag)
      if (Array.isArray(sourceTrace) && sourceTrace.length > 0) {
        let flag = false
        let calcTrace: any[] = []

        for (let i = 0; i < sourceTrace.length; i++) {
          const trace = sourceTrace[i]
          if (trace?.tag !== 'SOURCE: ') {
            continue
          }
          if (LocationUtil.findUastLocationInList(trace?.node?.loc, [sourceLoc], Config.prefixPath)) {
            flag = true
            calcTrace = sourceTrace.slice(i, sourceTrace.length)
            break
          }
        }
        if (!flag) {
          return
        }

        const attribute = `${sourceLoc};${currentNodeLoc}`
        const cliFinding: any = {
          output: attribute,
        }
        this.resultManager?.newFinding(cliFinding, InteractiveOutputStrategy.outputStrategyId)
        finding.desc = sourceLoc
        finding.sinkInfo = {
          sinkRes: attribute,
        }
        finding.issuecause = attribute
        finding.trace = calcTrace
        const trace = SourceLine.getNodeTrace(fclos, currentNode)
        trace.tag = 'SINK: '
        trace.affectedNodeName = AstUtil.prettyPrint(currentNode?.callee || currentNode)
        finding.trace.push(trace)
      }
      if (!TaintOutputStrategy.isNewFinding(this.resultManager, finding)) return
      this.resultManager?.newFinding(finding, TaintOutputStrategy.outputStrategyId)
      return finding
    }
  }
}

module.exports = AntQLHasFlow
