import type { EntryPoint } from '../../../engine/analyzer/common/entrypoint/entrypoint'

const _ = require('lodash')
const GoEntryPoint = require('../../../engine/analyzer/golang/common/entrypoint-collector/go-default-entrypoint')
const completeEntryPoint = require('../common-kit/entry-points-util')
const Config = require('../../../config')
const Checker = require('../../common/checker')

/**
 * Go taint_flow main entrypoint collector
 */
class MainEntrypointCollectChecker extends Checker {
  entryPoints: EntryPoint[]

  /**
   * constructor
   * @param resultManager
   */
  constructor(resultManager: any) {
    super(resultManager, 'go-main-entryPoints-collection')
    this.entryPoints = []
  }

  /**
   * starter trigger
   */
  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any): void {
    void scope
    void node
    void state
    void info
    if (!analyzer) return
    const { topScope } = analyzer
    this.prepareEntryPoints(topScope)
    analyzer.mainEntryPoints = this.entryPoints
  }

  /**
   * 添加main entryPoints
   * @param topScope
   */
  prepareEntryPoints(topScope: any): void {
    this.entryPoints = []
    if (Config.entryPointMode === 'ONLY_CUSTOM') return
    const packages = topScope?.context?.packages
    if (!packages) return
    let mainEntryPoints = GoEntryPoint.getMainEntryPoints(packages)
    if (_.isEmpty(mainEntryPoints)) {
      return
    }
    if (Array.isArray(mainEntryPoints)) {
      mainEntryPoints = _.uniqBy(
        mainEntryPoints,
        (value: any) => value?.ast?.fdef ?? value?.ast?.node ?? value?.qid ?? value
      )
    } else {
      mainEntryPoints = [mainEntryPoints]
    }
    mainEntryPoints.forEach((main: EntryPoint) => {
      if (main) {
        const entryPoint = completeEntryPoint(main, true)
        this.entryPoints.push(entryPoint)
      }
    })
  }
}

module.exports = MainEntrypointCollectChecker
