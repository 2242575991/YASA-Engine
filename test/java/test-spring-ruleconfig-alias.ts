import assert from 'assert'
import fs from 'fs'
import path from 'path'
import { spawnSync } from 'child_process'
import { after, before, describe, it } from 'mocha'

const Checker = require('../../src/checker/common/checker')
const CheckerManager = require('../../src/engine/analyzer/common/checker-manager')
const Rules = require('../../src/checker/common/rules-basic-handler')
const Config = require('../../src/config')

const ROOT = path.resolve(__dirname, '../..')
const OFFICIAL_CONFIG = path.join(ROOT, 'resource/example-rule-config/rule_config_java.json')
const CANONICAL = 'taint_flow_java_input_inner'
const SPRING = 'taint_flow_spring'
const LEGACY = 'taint_flow_spring_input'

type RuleConfig = {
  checkerIds?: unknown
  sources?: Record<string, unknown>
  sinks?: { FuncCallTaintSink: Array<Record<string, unknown>> }
  entrypoints?: Array<Record<string, unknown>>
}

type SarifLocation = {
  physicalLocation?: {
    artifactLocation?: { uri?: string }
    region?: { startLine?: number }
  }
}

type SarifResult = {
  entrypoint?: { functionName?: string }
  sinkInfo?: { sinkRule?: string; sinkAttribute?: string[] }
  locations?: SarifLocation[]
  codeFlows?: Array<{
    threadFlows?: Array<{
      locations?: Array<{ location?: SarifLocation }>
    }>
  }>
}

type Scan = { results: SarifResult[]; output: string; sarifWritten: boolean }

describe('Spring RuleConfig checker ID compatibility', function () {
  this.timeout(120000)
  let temporaryRoot: string
  let fixture: string
  let officialBytes: Buffer
  let sequence = 0

  before(() => {
    fs.mkdirSync(path.join(ROOT, 'report'), { recursive: true })
    temporaryRoot = fs.mkdtempSync(path.join(ROOT, 'report/spring-ruleconfig-'))
    fixture = path.join(temporaryRoot, 'source')
    fs.mkdirSync(fixture)
    officialBytes = fs.readFileSync(OFFICIAL_CONFIG)
    fs.writeFileSync(
      path.join(fixture, 'AliasController.java'),
      [
        'package regression;',
        'import org.springframework.web.bind.annotation.*;',
        '@RestController',
        'public class AliasController {',
        '  @GetMapping("/unsafe")',
        '  public void unsafe(@RequestParam String input) {',
        '    SinkUtil.sink(input);',
        '  }',
        '  @GetMapping("/safe")',
        '  public void safe(@RequestParam String input) {',
        '    SinkUtil.sink("constant");',
        '  }',
        '}',
        '',
      ].join('\n')
    )
  })

  after(() => {
    if (officialBytes) {
      assert.deepStrictEqual(fs.readFileSync(OFFICIAL_CONFIG), officialBytes)
    }
    if (temporaryRoot) fs.rmSync(temporaryRoot, { recursive: true, force: true })
  })

  function withRules<T>(configs: RuleConfig[], action: () => T): T {
    const previousFile = Config.ruleConfigFile
    const previousRules = Rules.getRules()
    const configFile = path.join(temporaryRoot, `rules-${sequence++}.json`)
    fs.writeFileSync(configFile, JSON.stringify(configs))
    Config.ruleConfigFile = configFile
    try {
      return action()
    } finally {
      Config.ruleConfigFile = previousFile
      Rules.initRules()
      const currentRules = Rules.getRules()
      currentRules.splice(0, currentRules.length, ...previousRules)
    }
  }

  function configFor(checkerIds: unknown, fsig = 'SinkUtil.sink'): RuleConfig {
    return {
      checkerIds,
      sources: { TaintSource: [{ path: 'input', introPoint: 4 }] },
      sinks: { FuncCallTaintSink: [{ fsig, args: ['0'], attribute: 'JavaCommandExec' }] },
      entrypoints: [{ packageName: 'regression.AliasController', functionName: 'unsafe' }],
    }
  }

  function load(checkerId: string, configs: RuleConfig[]): RuleConfig {
    return withRules(configs, () => new Checker({}, checkerId).checkerRuleConfigContent)
  }

  it('records the actual upstream registry and untouched official mismatch', () => {
    const registry = JSON.parse(
      fs.readFileSync(path.join(ROOT, 'resource/checker/checker-config.json'), 'utf8')
    ) as Array<{ checkerId: string; checkerPath: string }>
    assert.ok(
      registry.some(
        (checker) =>
          checker.checkerId === CANONICAL && checker.checkerPath === 'checker/taint/java/java-taint-checker.ts'
      )
    )
    assert.strictEqual(
      registry.some((checker) => checker.checkerId === SPRING),
      false
    )
    assert.strictEqual(
      registry.some((checker) => checker.checkerId === LEGACY),
      false
    )
    const official = JSON.parse(officialBytes.toString('utf8')) as RuleConfig[]
    assert.deepStrictEqual(official[0].checkerIds, ['taint_flow_java_input', LEGACY])
    const loaded = withRules(official, () => new Checker({}, CANONICAL).checkerRuleConfigContent)
    assert.deepStrictEqual(loaded.sinks, official[0].sinks)
  })

  for (const selector of [CANONICAL, SPRING, LEGACY]) {
    for (const ids of [selector, [selector]]) {
      it(`loads ${JSON.stringify(ids)} rules into the registered Spring checker`, () => {
        const expected = configFor(ids)
        const loaded = load(CANONICAL, [expected])
        assert.deepStrictEqual(loaded.sinks, expected.sinks)
        assert.deepStrictEqual(loaded.sources, expected.sources)
        assert.deepStrictEqual(loaded.entrypoints, expected.entrypoints)
      })
    }
  }

  for (const checkerId of [SPRING, LEGACY]) {
    it(`matches canonical rules when a checker reports the ${checkerId} alias`, () => {
      const expected = configFor(CANONICAL)
      assert.deepStrictEqual(load(checkerId, [expected]).sinks, expected.sinks)
    })
  }

  it('merges a rule block once when every alias occurs repeatedly', () => {
    const expected = configFor([SPRING, CANONICAL, LEGACY, SPRING, LEGACY])
    const loaded = load(CANONICAL, [expected])
    assert.deepStrictEqual(loaded.sinks, expected.sinks)
    assert.deepStrictEqual(loaded.sources, expected.sources)
    assert.deepStrictEqual(loaded.entrypoints, expected.entrypoints)
  })

  it('retains distinct matching blocks in their original order', () => {
    const configs = [configFor(SPRING, 'First.sink'), configFor([CANONICAL, LEGACY], 'Second.sink')]
    const loaded = load(CANONICAL, configs)
    assert.deepStrictEqual(
      loaded.sinks?.FuncCallTaintSink.map((sink) => sink.fsig),
      ['First.sink', 'Second.sink']
    )
  })

  it('does not reinterpret unrelated, malformed, or partial checker IDs', () => {
    const ids = [
      undefined,
      null,
      '',
      1,
      {},
      [],
      ['taint_flow_spring_extra'],
      'taint_flow_spring_input_extra',
      'taint_flow_java_input',
      ['taint_flow_js_input', false],
    ]
    for (const checkerIds of ids) {
      assert.deepStrictEqual(load(CANONICAL, [configFor(checkerIds)]), {})
    }
    assert.deepStrictEqual(load('taint_flow_js_input', [configFor(LEGACY)]), {})
    assert.deepStrictEqual(load('taint_flow_java_input', [configFor(LEGACY)]), {})
  })

  it('preserves the existing default Java checker and leaves input rule IDs unchanged', () => {
    const official = JSON.parse(officialBytes.toString('utf8')) as RuleConfig[]
    withRules(official, () => {
      const checker = new Checker({}, 'taint_flow_java_input')
      assert.deepStrictEqual(checker.checkerRuleConfigContent.sinks, official[0].sinks)
      assert.deepStrictEqual(Rules.getRules()[0].checkerIds, official[0].checkerIds)
    })
  })

  for (const checkerIds of [[SPRING], [LEGACY], [SPRING, LEGACY, CANONICAL, SPRING]]) {
    it(`loads one real checker for requested IDs ${checkerIds.join(',')}`, () => {
      withRules([configFor(LEGACY)], () => {
        const manager = new CheckerManager({}, checkerIds, [], [], Rules)
        assert.deepStrictEqual(Object.keys(manager.registered_checkers), [CANONICAL])
        assert.strictEqual(manager.checkpoints.check_at_start_analyze.length, 1)
        assert.strictEqual(
          manager.checkpoints.check_at_start_analyze[0].checkerRuleConfigContent.sinks.FuncCallTaintSink.length,
          1
        )
      })
    })
  }

  it('deduplicates an alias against the existing Java inner checker pack', () => {
    withRules([configFor(LEGACY)], () => {
      const manager = new CheckerManager({}, [SPRING, LEGACY], ['taint-flow-java-inner'], [], Rules)
      assert.deepStrictEqual(Object.keys(manager.registered_checkers).sort(), ['callgraph', 'sanitizer', CANONICAL])
      assert.strictEqual(
        manager.checkpoints.check_at_start_analyze.filter(
          (checker: { getCheckerId(): string }) => checker.getCheckerId() === CANONICAL
        ).length,
        1
      )
    })
  })

  it('resolves aliases inside a checker pack before deduplicating', () => {
    class AliasPackManager extends CheckerManager {
      loadCheckerPackConfigAsMap() {
        return new Map([['regression-spring', { checkerIds: [SPRING, LEGACY] }]])
      }
    }
    withRules([configFor(LEGACY)], () => {
      const manager = new AliasPackManager({}, [], ['regression-spring'], [], Rules)
      assert.deepStrictEqual(Object.keys(manager.registered_checkers), [CANONICAL])
      assert.strictEqual(manager.checkpoints.check_at_start_analyze.length, 1)
    })
  })

  function scan(selection: string[], configs?: RuleConfig[]): Scan {
    const scanDir = path.join(temporaryRoot, `scan-${sequence++}`)
    fs.mkdirSync(scanDir)
    let configFile = OFFICIAL_CONFIG
    if (configs) {
      configFile = path.join(scanDir, 'rules.json')
      fs.writeFileSync(configFile, JSON.stringify(configs))
    }
    const child = spawnSync(
      process.execPath,
      [
        '--require',
        'tsx/cjs',
        path.join(ROOT, 'src/main.ts'),
        '--sourcePath',
        fixture,
        '--analyzer',
        'JavaAnalyzer',
        '--ruleConfigFile',
        configFile,
        ...selection,
        '--report',
        path.join(scanDir, 'report'),
        '--workerCount',
        '1',
      ],
      { cwd: ROOT, encoding: 'utf8', timeout: 90000, maxBuffer: 8 * 1024 * 1024 }
    )
    const output = child.stdout + child.stderr
    assert.ifError(child.error)
    assert.strictEqual(child.status, 0, output)
    const sarifFile = path.join(scanDir, 'report/report.sarif')
    if (!fs.existsSync(sarifFile)) {
      // Upstream does not always write an empty report (e.g. a callgraph-only run).
      assert.match(output, /Findings\s+: 0/)
      console.log(`[PR73 CLI] ${selection.join(' ')}: findings=0, SARIF absent`)
      return { results: [], output, sarifWritten: false }
    }
    const sarif = JSON.parse(fs.readFileSync(sarifFile, 'utf8')) as {
      runs: Array<{ results: SarifResult[] }>
    }
    const results = sarif.runs.flatMap((run) => run.results)
    console.log(`[PR73 CLI] ${selection.join(' ')}: findings=${results.length}, SARIF written`)
    return { results, output, sarifWritten: true }
  }

  function assertUnsafeOnly(result: Scan, expectedChecker = CANONICAL): void {
    assert.strictEqual(result.results.length, 1, result.output)
    assert.strictEqual(result.sarifWritten, true)
    assert.ok(result.output.includes(`Loading checker: ${expectedChecker} from `))
    assert.strictEqual(result.results[0].entrypoint?.functionName, 'unsafe')
    assert.match(result.results[0].sinkInfo?.sinkRule ?? '', /SinkUtil\.sink/)
    assert.deepStrictEqual(result.results[0].sinkInfo?.sinkAttribute, ['JavaCommandExec'])
    assert.strictEqual(result.results[0].locations?.[0].physicalLocation?.region?.startLine, 7)
    const flows = result.results[0].codeFlows?.flatMap((flow) => flow.threadFlows ?? []) ?? []
    assert.ok(flows.length > 0, 'the finding must contain a real source-to-sink flow')
    for (const flow of flows) {
      const locations = flow.locations ?? []
      assert.ok(locations.length >= 2)
      assert.strictEqual(locations[0].location?.physicalLocation?.region?.startLine, 6)
      assert.strictEqual(locations.at(-1)?.location?.physicalLocation?.region?.startLine, 7)
    }
  }

  for (const checkerIds of [CANONICAL, SPRING, LEGACY, `${SPRING},${LEGACY},${CANONICAL}`]) {
    it(`CLI: official RuleConfig detects only the unsafe endpoint via ${checkerIds}`, () => {
      assertUnsafeOnly(scan(['--checkerIds', checkerIds]))
    })
  }

  it('CLI: the unmodified Java inner checker pack uses the official RuleConfig', () => {
    assertUnsafeOnly(scan(['--checkerPackIds', 'taint-flow-java-inner']))
  })

  it('CLI: default Java checker behavior remains equivalent', () => {
    assertUnsafeOnly(scan(['--checkerIds', 'taint_flow_java_input,callgraph']), 'taint_flow_java_input')
  })

  it('CLI: canonical-only configuration remains equivalent', () => {
    const configs = JSON.parse(officialBytes.toString('utf8')) as RuleConfig[]
    configs[0].checkerIds = [CANONICAL]
    assertUnsafeOnly(scan(['--checkerIds', CANONICAL], configs))
  })

  it('CLI: mixed canonical and alias rule IDs emit one finding', () => {
    const configs = JSON.parse(officialBytes.toString('utf8')) as RuleConfig[]
    configs[0].checkerIds = [CANONICAL, SPRING, LEGACY, CANONICAL]
    assertUnsafeOnly(scan(['--checkerIds', `${SPRING},${CANONICAL}`], configs))
  })

  it('CLI: unrelated checker rules do not bind to the Spring checker', () => {
    const configs = JSON.parse(officialBytes.toString('utf8')) as RuleConfig[]
    configs[0].checkerIds = ['taint_flow_js_input']
    assert.deepStrictEqual(scan(['--checkerIds', CANONICAL], configs).results, [])
  })
})
