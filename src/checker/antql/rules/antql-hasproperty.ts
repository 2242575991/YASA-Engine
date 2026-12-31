import type { Finding } from '../../../engine/analyzer/common/common-types'
import type { EntryPoint } from '../../../engine/analyzer/common/entrypoint/entrypoint'

const LocationUtil = require('../util/location-util')
const EntrypointUtil = require('../util/entrypoint-util')
const QidUnifyUtil = require('../../../util/qid-unify-util')
const Config = require('../../../config')
const SymbolUtil = require('../util/symbol-util')
const logger = require('../../../util/logger')(__filename)
const Checker = require('../../common/checker')
const InteractiveOutputStrategy = require('../../common/output/interactive-output-strategy')

function selectNonWildcardKeyword(pattern: string): string | undefined {
  const tokens = pattern.split('.')
  for (let i = tokens.length - 1; i >= 0; i--) {
    const token = tokens[i]?.trim()
    if (token && token !== '*' && token !== '**' && !token.includes('*')) {
      return token
    }
  }
  return undefined
}

/**
 *
 */
class AntQLHasProperty extends Checker {
  mng: any

  kit: any

  status: boolean

  output: string[]

  antQLSymbolMap: Map<string, string[]>

  alreadyExecutedEntries: Map<string, boolean>

  input: string

  /**
   *
   * @param mng
   */
  constructor(mng: any) {
    super(mng, 'antql_hasproperty')
    this.mng = mng
    this.kit = mng?.kit
    this.status = false
    this.output = []
    this.antQLSymbolMap = new Map()
    this.alreadyExecutedEntries = new Map()
    this.input = ''
  }

  /**
   * 配置输出策略
   */
  getStrategyId(): string[] {
    return [InteractiveOutputStrategy.outputStrategyId]
  }

  /**
   * 处理输入
   * @param args
   */
  handleInput(args: string[]): void {
    if (!Array.isArray(args) || args.length !== 1 || typeof args[0] !== 'string') {
      logger.error('args 不合法')
      this.status = false
      return
    }
    this.input = args[0]
    this.output = []
    this.status = true
    this.alreadyExecutedEntries = new Map()
  }

  /**
   * 处理输出
   */
  handleOutput(): void {
    const finding: Finding = {
      output: '',
    }
    if (typeof this.input === 'string' && this.input.length > 0) {
      if (this.input.includes('*') || this.input.includes('**')) {
        const output: string[] = []
        const qidList = Array.from(this.antQLSymbolMap.keys())
        for (const qid of qidList) {
          if (SymbolUtil.matchPattern(qid, this.input)) {
            const locations = this.antQLSymbolMap.get(qid)
            if (locations) {
              output.push(...locations)
            }
          }
        }
        finding.output = output.join(',')
      } else if (this.antQLSymbolMap.has(this.input)) {
        const locations = this.antQLSymbolMap.get(this.input)
        finding.output = locations ? locations.join(',') : ''
      }
    }
    this.status = false
    this.resultManager?.newFinding(finding, InteractiveOutputStrategy.outputStrategyId)
  }

  /**
   * 通过callgraph获取entrypoint
   */
  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any): void {
    void scope
    void node
    void state
    void info
    if (!this.status || !analyzer || !this.input) {
      return
    }
    analyzer.entryPoints = []
    const fullCallGraphFileEntryPoint = require('../../common/full-callgraph-file-entrypoint')

    const keyword = selectNonWildcardKeyword(this.input)
    if (keyword) {
      const fullCallGraphEntrypoint = fullCallGraphFileEntryPoint.getEntryPointsUsingCallGraphByKeyWords(
        [keyword],
        analyzer.ainfo?.callgraph,
        analyzer.fileManager,
        analyzer
      )
      const uniqueEntries = EntrypointUtil.mergeEntryPoints(fullCallGraphEntrypoint, analyzer.entryPoints)

      const prepareEntryPoints: EntryPoint[] = []
      for (const key of uniqueEntries.keys()) {
        if (!this.alreadyExecutedEntries.has(key)) {
          this.alreadyExecutedEntries.set(key, true)
          const entryPoint = uniqueEntries.get(key)
          if (entryPoint) {
            prepareEntryPoints.push(entryPoint)
          }
        }
      }
      analyzer.entryPoints = prepareEntryPoints
    }
  }

  /**
   *
   */
  triggerAtEndOfNode(analyzer: any, scope: any, node: any, state: any, info: any): void {
    void analyzer
    void state
    if ((node?.type === 'Identifier' || node?.type === 'MemberAccess') && info) {
      this.checkIsIdentifier(node, info.val, scope, info)
    }
  }

  /**
   *
   */
  private checkIsIdentifier(node: any, res: any, scope: any, info: any): void {
    void scope
    void info
    const checkQid = QidUnifyUtil.qidUnifyForQL(res)
    if (checkQid && node) {
      const nodeLoc = LocationUtil.convertUastLocationToString(node.loc, Config.prefixPath)
      if (!this.antQLSymbolMap.has(checkQid)) {
        this.antQLSymbolMap.set(checkQid, [])
      }
      const locations = this.antQLSymbolMap.get(checkQid)
      if (locations && !locations.includes(nodeLoc)) {
        locations.push(nodeLoc)
      }
    }
  }
}

module.exports = AntQLHasProperty
