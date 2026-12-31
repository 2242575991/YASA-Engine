import type { Finding } from '../../../engine/analyzer/common/common-types'

const LocationUtil = require('../util/location-util')
const QidUnifyUtil = require('../../../util/qid-unify-util')
const Config = require('../../../config')
const Checker = require('../../common/checker')
const InteractiveOutputStrategy = require('../../common/output/interactive-output-strategy')

/**
 *
 */
class AntqlGetBaseClass extends Checker {
  mng: any

  status: boolean

  output: string[]

  symbolMap: Map<string, string>

  classToBaseMap: Map<string, string>

  input: string

  /**
   *
   * @param mng
   */
  constructor(mng: any) {
    super(mng, 'antql_getbaseclass')
    this.mng = mng
    this.status = false
    this.output = []
    this.symbolMap = new Map()
    this.classToBaseMap = new Map()
    this.input = ''
  }

  /**
   * 配置输出策略
   */
  getStrategyId(): string[] {
    return [InteractiveOutputStrategy.outputStrategyId]
  }

  /**
   * 处理输入，0 = className
   * @param args
   */
  handleInput(args: string[]): void {
    if (!Array.isArray(args) || args.length !== 1 || typeof args[0] !== 'string') {
      console.error('args 不合法')
      this.status = false
      return
    }
    this.input = args[0]
    this.status = true
  }

  /**
   * 处理输出
   */
  handleOutput(): void {
    this.status = false
    const result = this.classToBaseMap.get(this.input) ?? ''
    const finding: Finding = {
      output: result,
    }
    this.resultManager?.newFinding(finding, InteractiveOutputStrategy.outputStrategyId)
  }

  /**
   * 更新基类的类型，记录全类名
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
      if (superSymbol && (superSymbol?.vtype === 'object' || superSymbol?.vtype === 'class')) {
        const superClassId = QidUnifyUtil.qidUnifyForQL(superSymbol)
        const classId = QidUnifyUtil.qidUnifyForQL(info?.val)
        if (!classId || !superClassId) {
          return
        }

        const nodeLoc = LocationUtil.convertUastLocationToString(node.loc, Config.prefixPath)
        this.classToBaseMap.set(classId, superClassId)
        this.symbolMap.set(classId, nodeLoc)
      }
    }
  }
}

module.exports = AntqlGetBaseClass
