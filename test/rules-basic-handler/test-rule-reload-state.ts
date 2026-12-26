import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { after, afterEach, before, beforeEach, describe, it } from 'mocha'

const Config = require('../../src/config')
const Rules = require('../../src/checker/common/rules-basic-handler')
const CheckerBase = require('../../src/checker/common/checker')

describe('rule configuration reload state', () => {
  const originalRuleConfigFile = Config.ruleConfigFile
  const originalTraceStrategy = Config.taintTraceOutputStrategy
  let fixtureDir: string
  let firstFile: string
  let secondFile: string
  let emptyFile: string

  function precondition(id: string, fsig: string) {
    return {
      id,
      fsig,
      preconditionType: 'FunctionCallPrecondition',
      preconditionScenario: 'PRECONDITION.VALIDATE_BY_FUNCTIONCALL',
    }
  }

  before(() => {
    fs.mkdirSync(path.join(process.cwd(), 'report'), { recursive: true })
    fixtureDir = fs.mkdtempSync(path.join(process.cwd(), 'report', 'rule-reload-'))
    firstFile = path.join(fixtureDir, 'first.json')
    secondFile = path.join(fixtureDir, 'second.json')
    emptyFile = path.join(fixtureDir, 'empty.json')
    fs.writeFileSync(
      firstFile,
      JSON.stringify([
        {
          checkerIds: ['reload-fixture'],
          preconditions: [precondition('first-only', 'first.validate'), precondition('shared', 'first.shared')],
        },
      ])
    )
    fs.writeFileSync(
      secondFile,
      JSON.stringify([
        {
          checkerIds: ['reload-fixture'],
          preconditions: [precondition('second-only', 'second.validate'), precondition('shared', 'second.shared')],
        },
      ])
    )
    fs.writeFileSync(emptyFile, '[]')
  })

  beforeEach(() => {
    Config.ruleConfigFile = firstFile
    Rules.initRules()
    Rules.loadAndStoreAllPreconditions()
  })

  afterEach(() => {
    Config.ruleConfigFile = originalRuleConfigFile
    Config.taintTraceOutputStrategy = originalTraceStrategy
    Rules.initRules()
  })

  after(() => {
    fs.rmSync(fixtureDir, { recursive: true, force: true })
  })

  it('replaces the precondition index when a different configuration is loaded', () => {
    Config.ruleConfigFile = secondFile
    Rules.initRules()

    assert.deepStrictEqual(Rules.findPreconditionByIds(['first-only']), [])
    assert.deepStrictEqual(Rules.findPreconditionByIds(['second-only']), [
      precondition('second-only', 'second.validate'),
    ])
  })

  it('uses the new definition when both configurations contain the same precondition ID', () => {
    Config.ruleConfigFile = secondFile
    Rules.initRules()

    assert.deepStrictEqual(Rules.findPreconditionByIds(['shared']), [precondition('shared', 'second.shared')])
  })

  it('clears custom rules and preconditions when no rule file is configured', () => {
    Config.ruleConfigFile = ''
    Rules.initRules()

    assert.deepStrictEqual(Rules.getRules(), [])
    assert.deepStrictEqual(Rules.findAllPreconditions(), [])
  })

  it('clears preconditions when the next configuration is an empty rule array', () => {
    Config.ruleConfigFile = emptyFile
    Rules.initRules()

    assert.deepStrictEqual(Rules.getRules(), [])
    assert.deepStrictEqual(Rules.findAllPreconditions(), [])
  })

  it('refreshes global preconditions through the checker constructor used by scans', () => {
    Config.ruleConfigFile = secondFile
    const checker = new CheckerBase({}, 'reload-fixture')

    assert.deepStrictEqual(checker.checkerRuleConfigContent.preconditions, Rules.findAllPreconditions())
  })

  it('keeps every precondition available across repeated checker construction for the same file', () => {
    const first = new CheckerBase({}, 'reload-fixture')
    const second = new CheckerBase({}, 'reload-fixture')

    assert.deepStrictEqual(first.checkerRuleConfigContent, second.checkerRuleConfigContent)
    assert.deepStrictEqual(Rules.findAllPreconditions(), [
      precondition('first-only', 'first.validate'),
      precondition('shared', 'first.shared'),
    ])
  })
})
