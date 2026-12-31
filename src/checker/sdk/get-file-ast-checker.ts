import type { Finding } from '../../engine/analyzer/common/common-types'

const Checker = require('../common/checker')
const InteractiveOutputStrategy = require('../common/output/interactive-output-strategy')
const logger = require('../../util/logger')(__filename)

function normalizePathKey(filePath: string): string {
  return filePath.replace(/\\/g, '/').replace(/^([a-z]):/, (_match: string, drive: string) => `${drive.toUpperCase()}:`)
}

function createCycleSafeAstReplacer(): (this: any, key: string, value: any) => any {
  const ancestors: object[] = []
  return function (this: any, key: string, value: any): any {
    if (key === 'parent') {
      return undefined
    }
    if (value === undefined) {
      return ''
    }
    if (value && typeof value === 'object') {
      while (ancestors.length > 0 && ancestors[ancestors.length - 1] !== this) {
        ancestors.pop()
      }
      if (ancestors.includes(value)) {
        return undefined
      }
      ancestors.push(value)
    }
    return value
  }
}

/**
 * 获取文件的AST
 */
class GetFileAstChecker extends Checker {
  input: string

  output: any[]

  status: boolean

  fileManager: Record<string, any>

  symbolTable: any

  /**
   *
   * @param mng
   */
  constructor(mng: any) {
    super(mng, 'get_file_ast')
    this.input = ''
    this.output = []
    this.status = false
    this.fileManager = {}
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

  private lookupFileEntry(targetPath: string): any {
    if (!this.fileManager || typeof this.fileManager !== 'object' || !targetPath) {
      return undefined
    }
    if (Object.prototype.hasOwnProperty.call(this.fileManager, targetPath)) {
      return this.fileManager[targetPath]
    }
    const normalizedTarget = normalizePathKey(targetPath)
    for (const [key, val] of Object.entries(this.fileManager)) {
      if (normalizePathKey(key) === normalizedTarget) {
        return val
      }
    }
    return undefined
  }

  private resolveAstNode(rawEntry: any): any {
    if (!rawEntry) return undefined
    let resolved = rawEntry
    if (typeof resolved === 'string') {
      resolved = this.symbolTable?.get?.(resolved)
    } else if (
      typeof resolved === 'object' &&
      typeof resolved.uuid === 'string' &&
      !resolved.astNode &&
      !resolved.ast
    ) {
      resolved = this.symbolTable?.get?.(resolved.uuid) ?? resolved
    }
    if (!resolved || typeof resolved !== 'object') return undefined
    return resolved.astNode ?? resolved.ast?.node ?? (resolved.type === 'CompileUnit' ? resolved : undefined)
  }

  /**
   * 处理输出
   */
  handleOutput(): void {
    const finding: Finding = {
      output: '',
    }
    const rawEntry = this.lookupFileEntry(this.input)
    const astNode = this.resolveAstNode(rawEntry)
    if (astNode) {
      finding.output = JSON.stringify(astNode, createCycleSafeAstReplacer())
      this.resultManager?.newFinding(finding, InteractiveOutputStrategy.outputStrategyId)
    }
    this.status = false
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any): void {
    void scope
    void node
    void state
    void info
    this.fileManager = analyzer?.fileManager || {}
    this.symbolTable = analyzer?.symbolTable
  }
}
module.exports = GetFileAstChecker
