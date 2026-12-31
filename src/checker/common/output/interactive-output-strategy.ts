import type { IResultManager } from '../../../engine/analyzer/common/result-manager'
import type { ResponseObject } from '../../../engine/analyzer/common/common-types'

const OutputStrategy = require('../../../engine/analyzer/common/output-strategy')

/**
 *
 */
class InteractiveOutputStrategy extends OutputStrategy {
  static outputStrategyId = 'interactive'

  /**
   *
   */
  constructor() {
    super()
    this.outputFilePath = ''
  }

  /**
   * output callgraph findings
   *
   * @param resultManager
   * @param outputFilePath
   * @param config
   * @param printf
   */
  outputFindings(resultManager: IResultManager, outputFilePath: string, config: any, printf: any): ResponseObject {
    void outputFilePath
    void config
    void printf
    const response = {
      body: '',
    }
    const allFindings = resultManager?.getFindings?.()
    if (allFindings && typeof allFindings === 'object') {
      const findings = allFindings[InteractiveOutputStrategy.outputStrategyId]
      if (
        findings &&
        typeof findings === 'object' &&
        typeof (findings as Iterable<any>)[Symbol.iterator] === 'function'
      ) {
        const result = new Set<string>()
        for (const finding of findings as Iterable<any>) {
          if (finding?.output && typeof finding.output === 'string' && finding.output !== '') {
            result.add(finding.output)
          }
        }
        response.body = [...result].join(',')
      }
    }
    console.log(JSON.stringify(response))
    return response
  }
}

module.exports = InteractiveOutputStrategy
