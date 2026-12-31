import type { IOutputStrategy } from './output-strategy'

const path = require('path')
const { glob } = require('fast-glob')
const logger = require('../../../util/logger')(__filename)
const { yasaLog } = require('../../../util/format-util')

type StrategyRegistry = Record<string, IOutputStrategy>

interface StrategyClass {
  new (): IOutputStrategy
  outputStrategyId?: string
  prototype: any
  name?: string
}

/**
 *
 */
class OutputStrategyAutoRegister {
  strategyRegistry: StrategyRegistry

  strategiesDirectory: string

  /**
   *
   */
  constructor() {
    this.strategyRegistry = {}
    this.strategiesDirectory = path.join(__dirname, '../../../checker/common/output/')
  }

  /**
   * 自动注册所有输出策略
   */
  autoRegisterAllStrategies(): StrategyRegistry {
    try {
      const jsFiles = glob.sync('**/*.{js,ts}', {
        cwd: this.strategiesDirectory,
        absolute: true,
        ignore: [
          '**/node_modules/**',
          '**/*.d.ts',
          '**/OutputStrategyAutoRegister.{js,ts}',
          '**/OutputStrategy.{js,ts}',
          '**/output-strategy-auto-register.{js,ts}',
          '**/output-strategy.{js,ts}',
        ],
      })

      const registeredIds: string[] = []

      for (const filePath of jsFiles) {
        const strategyId = this.registerStrategyFromFile(filePath)
        if (strategyId) {
          registeredIds.push(strategyId)
        }
      }

      if (registeredIds.length > 0) {
        yasaLog(`Registered output strategy: ${registeredIds.join(', ')}`, 'report')
      }
      return this.strategyRegistry
    } catch (error) {
      logger.error('Error auto-registering output strategies:', error)
      throw error
    }
  }

  /**
   * 从单个文件注册策略
   * @param filePath
   */
  registerStrategyFromFile(filePath: string): string | null {
    if (!filePath || typeof filePath !== 'string' || filePath.endsWith('.d.ts')) {
      return null
    }
    try {
      const resolvedPath = require.resolve(filePath)
      delete require.cache[resolvedPath]

      const rawModule = require(resolvedPath)
      if (!rawModule) {
        return null
      }

      const StrategyModule: StrategyClass | null =
        typeof rawModule === 'function' ? (rawModule as StrategyClass) : this.findStrategyClass(rawModule)

      if (!StrategyModule || !this.isSubclassOfOutputStrategy(StrategyModule)) {
        return null
      }

      if (!Object.prototype.hasOwnProperty.call(StrategyModule, 'outputStrategyId')) {
        return null
      }

      const strategyId = StrategyModule.outputStrategyId
      if (!strategyId || typeof strategyId !== 'string') {
        return null
      }

      const strategyInstance = new StrategyModule()
      this.registerStrategy(strategyId, strategyInstance)

      return strategyId
    } catch (error: any) {
      logger.error(`Error registering strategy from ${path.basename(filePath)}:`, error?.message)
      return null
    }
  }

  /**
   * 从模块导出对象中查找继承自 OutputStrategy 的策略类
   * @param moduleExports
   */
  findStrategyClass(moduleExports: Record<string, any>): StrategyClass | null {
    if (!moduleExports || typeof moduleExports !== 'object') {
      return null
    }

    if (typeof moduleExports.default === 'function' && this.isSubclassOfOutputStrategy(moduleExports.default)) {
      return moduleExports.default as StrategyClass
    }

    for (const exportItem of Object.values(moduleExports)) {
      if (typeof exportItem === 'function' && this.isSubclassOfOutputStrategy(exportItem as StrategyClass)) {
        return exportItem as StrategyClass
      }
    }

    if (typeof moduleExports.default === 'function') {
      return moduleExports.default as StrategyClass
    }

    const exportedClasses = Object.values(moduleExports).filter(
      (exportItem: any) => typeof exportItem === 'function' && /^[A-Z]/.test(exportItem.name)
    )

    return exportedClasses.length > 0 ? (exportedClasses[0] as StrategyClass) : null
  }

  /**
   * 检查类是否继承自 OutputStrategy（排除基类自身）
   * @param StrategyClass
   */
  isSubclassOfOutputStrategy(StrategyClass: StrategyClass): boolean {
    if (typeof StrategyClass !== 'function' || !StrategyClass.prototype) {
      return false
    }
    if (StrategyClass.name === 'OutputStrategy') {
      return false
    }

    let currentProto = Object.getPrototypeOf(StrategyClass.prototype)
    while (currentProto) {
      if (currentProto.constructor?.name === 'OutputStrategy') {
        return true
      }
      currentProto = Object.getPrototypeOf(currentProto)
    }

    return false
  }

  /**
   * 注册单个策略
   * @param strategyId
   * @param strategy
   */
  registerStrategy(strategyId: string, strategy: IOutputStrategy): void {
    if (this.strategyRegistry[strategyId]) {
      logger.warn(`Strategy ID ${strategyId} already registered, overwriting`)
    }
    this.strategyRegistry[strategyId] = strategy
  }

  /**
   * 获取所有已注册的策略
   */
  getStrategyRegistry(): StrategyRegistry {
    return { ...this.strategyRegistry }
  }

  /**
   * 根据ID获取策略
   * @param strategyId
   */
  getStrategy(strategyId: string): IOutputStrategy | undefined {
    return this.strategyRegistry[strategyId]
  }
}

module.exports = OutputStrategyAutoRegister
