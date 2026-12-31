import type { Finding } from '../../../engine/analyzer/common/common-types'

const LocationUtil = require('../util/location-util')
const QidUnifyUtil = require('../../../util/qid-unify-util')
const Checker = require('../../common/checker')
const Config = require('../../../config')
const InteractiveOutputStrategy = require('../../common/output/interactive-output-strategy')

function normalizeClassId(symbol: any): string | undefined {
  const rawQid =
    typeof symbol?.qid === 'string' && symbol.qid.length > 0 ? symbol.qid : QidUnifyUtil.qidUnifyForQL(symbol)
  if (typeof rawQid !== 'string' || rawQid.length === 0) {
    return undefined
  }
  return rawQid.replace(/^\//, '').replace(/\//g, '.').replace('syslib_from.', '')
}

/**
 *
 */
class AntqlGetSubClass extends Checker {
  mng: any

  status: boolean

  output: string[]

  symbolMap: Map<string, string>

  classToBaseMap: Map<string, string>

  baseToSubClassMap: Map<string, string[]>

  input: string

  indirect: boolean

  /**
   *
   * @param mng
   */
  constructor(mng: any) {
    super(mng, 'antql_getsubclass')
    this.mng = mng
    this.status = false
    this.output = []
    this.symbolMap = new Map()
    this.classToBaseMap = new Map()
    this.baseToSubClassMap = new Map()
    this.input = ''
    this.indirect = false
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
    if (!Array.isArray(args) || args.length !== 2 || typeof args[0] !== 'string') {
      console.error('args 不合法')
      this.status = false
      return
    }
    this.input = args[0]
    this.output = []
    this.indirect = args[1] === 'true'
    this.status = true
  }

  /**
   * 获取所有子类（直接+间接），返回全限定名列表字符串
   * @param baseClassName
   */
  getAllSubClasses(baseClassName: string): string {
    if (!baseClassName) return ''
    const result = new Set<string>()
    const visited = new Set<string>()

    const dfs = (base: string): void => {
      if (visited.has(base)) return
      visited.add(base)

      const subClasses = this.baseToSubClassMap.get(base) || []
      for (const sub of subClasses) {
        if (!result.has(sub)) {
          result.add(sub)
          dfs(sub)
        }
      }
    }

    dfs(baseClassName)
    return Array.from(result).join(',')
  }

  /**
   * 处理输出
   */
  handleOutput(): void {
    this.status = false

    const finding: Finding = {
      output: '',
    }
    if (this.input) {
      if (this.indirect) {
        finding.output = this.getAllSubClasses(this.input)
      } else if (this.baseToSubClassMap.has(this.input)) {
        finding.output = this.baseToSubClassMap.get(this.input)?.join(',') ?? ''
      }
    }
    this.resultManager?.newFinding(finding, InteractiveOutputStrategy.outputStrategyId)
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtEndOfNode(analyzer: any, scope: any, node: any, state: any, info: any): void {
    void analyzer
    void scope
    void state
    if (node?.type === 'ClassDefinition') {
      const superSymbol = info?.val?.super
      if (superSymbol) {
        const superClassId = normalizeClassId(superSymbol)
        const classId = normalizeClassId(info?.val)
        if (!superClassId || !classId) {
          return
        }

        const nodeLoc = LocationUtil.convertUastLocationToString(node.loc, Config.prefixPath)
        this.classToBaseMap.set(classId, superClassId)

        if (!this.baseToSubClassMap.has(superClassId)) {
          this.baseToSubClassMap.set(superClassId, [])
        }
        const subs = this.baseToSubClassMap.get(superClassId)!
        if (!subs.includes(classId)) {
          subs.push(classId)
        }

        this.symbolMap.set(classId, nodeLoc)
      }
    }
  }
}

module.exports = AntqlGetSubClass
