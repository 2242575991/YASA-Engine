import type { Finding } from '../../engine/analyzer/common/common-types'

const Checker = require('../common/checker')
const InteractiveOutputStrategy = require('../common/output/interactive-output-strategy')
const SourceLine = require('../../engine/analyzer/common/source-line')
const logger = require('../../util/logger')(__filename)
const AstUtil = require('../../util/ast-util')

/**
 * 获取AST节点对应的源码片段
 */
class GetAstSourceCodeChecker extends Checker {
  input: string

  output: any[]

  status: boolean

  /**
   *
   * @param mng
   */
  constructor(mng: any) {
    super(mng, 'get_ast_source_code')
    this.input = ''
    this.output = []
    this.status = false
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
  }

  /**
   *
   * @param success
   * @param message
   * @param body
   */
  handleOutput(success?: boolean, message?: string, body?: any): void {
    void success
    void message
    void body
    const finding: Finding = {
      output: '',
    }
    let ast: any
    if (typeof this.input !== 'string' || this.input.trim() === '') {
      finding.output = 'error: invalid ast json input'
      this.resultManager?.newFinding(finding, InteractiveOutputStrategy.outputStrategyId)
      this.status = false
      return
    }
    try {
      ast = JSON.parse(this.input)
    } catch (_err) {
      finding.output = 'error: invalid ast json input'
      this.resultManager?.newFinding(finding, InteractiveOutputStrategy.outputStrategyId)
      this.status = false
      return
    }

    let content = ''
    if (ast && typeof ast === 'object' && ast.loc) {
      const code = SourceLine.getCodeByLocation(ast.loc)
      if (typeof code === 'string' && code.length > 0) {
        content = code
      } else {
        content = AstUtil.prettyPrint(ast) || ''
      }
    } else {
      content = 'error: ast has no loc, please check it'
    }
    finding.output = content
    this.resultManager?.newFinding(finding, InteractiveOutputStrategy.outputStrategyId)
    this.status = false
  }
}

module.exports = GetAstSourceCodeChecker
