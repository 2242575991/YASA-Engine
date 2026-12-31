import type { IResultManager } from '../../../engine/analyzer/common/result-manager'
import type { IConfig } from '../../../config'

const fs = require('fs')
const path = require('path')
const OutputStrategy = require('../../../engine/analyzer/common/output-strategy')
const logger = require('../../../util/logger')(__filename)
const { createWriteStream } = fs

function toRecordEntries(collection: unknown): Array<[string, any]> {
  if (!collection) return []
  if (collection instanceof Map) {
    return Array.from(collection.entries()).map(([k, v]) => [String(k), v])
  }
  if (typeof collection === 'object') {
    return Object.entries(collection as Record<string, any>)
  }
  return []
}

function createCycleSafeReplacer(): (this: any, key: string, value: any) => any {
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
 *
 */
class CallgraphOutputStrategy extends OutputStrategy {
  static outputStrategyId = 'callgraph'

  /**
   *
   */
  constructor() {
    super()
    this.outputFilePath = 'callgraph.json'
  }

  /**
   * 流式写入 CG 内容到文件，避免内存溢出
   * 使用原生 JSON.stringify 配合 replacer 提升性能，同时保持流式写入
   * @param cgContent - 调用图内容，包含 nodes 和 edges
   * @param filePath - 输出文件路径
   */
  private writeCgContentToStream(
    cgContent: { nodes?: Record<string, any> | Map<string, any>; edges?: Record<string, any> | Map<string, any> },
    filePath: string
  ): void {
    fs.mkdirSync(path.dirname(filePath), { recursive: true })
    const writeStream = createWriteStream(filePath, { encoding: 'utf8', highWaterMark: 64 * 1024 })
    const bufferSize = 1024 * 1024 // 1MB 缓冲区
    const chunks: string[] = []
    let currentSize = 0

    const flush = (): void => {
      if (chunks.length > 0) {
        writeStream.write(chunks.join(''))
        chunks.length = 0
        currentSize = 0
      }
    }

    const append = (str: string): void => {
      chunks.push(str)
      currentSize += str.length
      if (currentSize >= bufferSize) {
        flush()
      }
    }

    try {
      append('{')

      append('"nodes":{')
      const nodeEntries = toRecordEntries(cgContent?.nodes)
      for (let i = 0; i < nodeEntries.length; i++) {
        if (i > 0) {
          append(',')
        }
        const [key, nodeValue] = nodeEntries[i]
        const serializedNode = JSON.stringify(nodeValue, createCycleSafeReplacer())
        append(`${JSON.stringify(key)}:${serializedNode}`)
      }
      append('}')

      append(',"edges":{')
      const edgeEntries = toRecordEntries(cgContent?.edges)
      for (let i = 0; i < edgeEntries.length; i++) {
        if (i > 0) {
          append(',')
        }
        const [key, edgeValue] = edgeEntries[i]
        const serializedEdge = JSON.stringify(edgeValue, createCycleSafeReplacer())
        append(`${JSON.stringify(key)}:${serializedEdge}`)
      }
      append('}')

      append('}')
      flush()
    } finally {
      writeStream.end()
    }
  }

  /**
   * output callgraph findings
   *
   * @param resultManager - 结果管理器
   * @param outputFilePath - 输出文件路径
   * @param config - 配置对象
   * @param printf - 打印函数（未使用）
   */
  outputFindings(resultManager: IResultManager, outputFilePath: string, config: IConfig, printf: any): void {
    void printf
    const allFindings = resultManager?.getFindings?.()
    if (allFindings) {
      const findings = allFindings[CallgraphOutputStrategy.outputStrategyId]
      if (config?.reportDir) {
        if (config.dumpCG || config.dumpAllCG) {
          const callgraph = findings
          if (Array.isArray(callgraph) && callgraph.length > 0 && typeof callgraph[0]?.dumpGraph === 'function') {
            const astManager = (callgraph[0] as any).astManager
            const symbolTable = (callgraph[0] as any).symbolTable
            const cgContent = callgraph[0].dumpGraph(astManager, symbolTable)

            if (cgContent) {
              const targetFileName = outputFilePath || this.outputFilePath || 'callgraph.json'
              const cgFilePath = path.join(config.reportDir, targetFileName)
              logger.info(`start dump CG to ${cgFilePath}`)
              this.writeCgContentToStream(cgContent, cgFilePath)
              logger.info(`CG info is write to ${cgFilePath}`)
            }
          } else {
            logger.warn('dumpCG is not available for callgraph is not found in checker printings')
          }
        }
      } else {
        logger.warn('There is no report directory specified for reporting results')
      }
    }
  }
}

module.exports = CallgraphOutputStrategy
