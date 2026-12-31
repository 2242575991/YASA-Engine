import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'
import {
  clearTotalErrors,
  getErrorStats,
  getTotalErrors,
  handleException,
  incrementErrorStat,
} from '../../src/engine/analyzer/common/exception-handler'

const OutputStrategy = require('../../src/engine/analyzer/common/output-strategy')
const OutputStrategyAutoRegister = require('../../src/engine/analyzer/common/output-strategy-auto-register')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')

describe('OutputStrategyAutoRegister ESM/ignore guards and ResultManager / ExceptionHandler safety', () => {
  it('unwraps ES module default/named Strategy classes and guards non-function or base OutputStrategy classes', () => {
    const registrar = new OutputStrategyAutoRegister()

    class CustomEsmStrategy extends OutputStrategy {
      static outputStrategyId = 'custom_esm_strategy'
      outputFindings() {
        return { body: 'ok' }
      }
    }

    assert.strictEqual(registrar.isSubclassOfOutputStrategy({} as any), false)
    assert.strictEqual(registrar.isSubclassOfOutputStrategy(OutputStrategy), false)
    assert.strictEqual(registrar.isSubclassOfOutputStrategy(CustomEsmStrategy), true)

    assert.strictEqual(registrar.findStrategyClass({ default: CustomEsmStrategy }), CustomEsmStrategy)
    assert.strictEqual(registrar.findStrategyClass({ helper: 1, CustomEsmStrategy }), CustomEsmStrategy)
  })

  it('registers ESM-exported strategy files and ignores .d.ts declaration files during autoRegisterAllStrategies', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-out-strat-'))
    const outputBasePath = require.resolve('../../src/engine/analyzer/common/output-strategy').replace(/\\/g, '/')
    try {
      fs.writeFileSync(
        path.join(tmpDir, 'esm-custom-strategy.js'),
        `const OutputStrategy = require('${outputBasePath}');
class EsmCustomStrategy extends OutputStrategy {
  static outputStrategyId = 'esm_custom';
}
exports.__esModule = true;
exports.default = EsmCustomStrategy;
`,
        'utf8'
      )
      fs.writeFileSync(path.join(tmpDir, 'broken.d.ts'), 'export declare class Broken {}\n', 'utf8')

      const registrar = new OutputStrategyAutoRegister()
      registrar.strategiesDirectory = tmpDir
      const registry = registrar.autoRegisterAllStrategies()
      assert.ok(registry.esm_custom, 'expected ESM default-exported strategy to be registered')
      assert.strictEqual(registrar.registerStrategyFromFile(path.join(tmpDir, 'broken.d.ts')), null)
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('ignores nullish or primitive findings in ResultManager.newFinding without throwing', () => {
    const rm = new ResultManager()
    assert.doesNotThrow(() => {
      rm.newFinding(null as any, 'callchain')
      rm.newFinding(undefined as any, 'taint')
    })
    assert.deepStrictEqual(rm.getFindings(), {})

    rm.newFinding({ issue: 'valid', node: { loc: { sourcefile: 'a.js', start: { line: 1 } } } }, 'custom_bucket')
    assert.strictEqual(rm.getFindings().custom_bucket.length, 1)
  })

  it('falls back unknown error stat categories to otherErrors and resets cleanly in ExceptionHandler', () => {
    clearTotalErrors()
    incrementErrorStat('parseErrors')
    incrementErrorStat('unknownCategory' as any)
    const stats = getErrorStats()
    assert.strictEqual(stats.parseErrors, 1)
    assert.strictEqual(stats.otherErrors, 1)

    handleException(new Error('boom'), '', 'unit-test-err')
    assert.strictEqual(getTotalErrors().length, 1)
    clearTotalErrors()
    assert.strictEqual(getTotalErrors().length, 0)
  })
})
