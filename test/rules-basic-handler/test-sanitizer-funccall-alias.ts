import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { after, afterEach, before, beforeEach, describe, it } from 'mocha'
import { PrimitiveValue } from '../../src/engine/analyzer/common/value/primitive'
import { toPreconditionAsSanitizer } from '../../src/checker/common/value/precondition'

const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const SanitizerChecker = require('../../src/checker/sanitizer/sanitizer-checker')
const SanitizerTag = require('../../src/checker/common/value/sanitizer-tag')

const ROOT = path.resolve(__dirname, '../..')
const OFFICIAL_CONFIG = path.join(ROOT, 'resource/example-rule-config/rule_config_php.json')
const FUNCTION_CALL = 'FunctionCallSanitizer'
const FILTER = 'SANITIZER.FILTER_BY_FUNCTIONCALL'
const VALIDATE = 'SANITIZER.VALIDATE_BY_FUNCTIONCALL'
const DEFAULT = 'SANITIZER.DEFAULT'
const GROUPS = ['FuncCallSanitizer', FUNCTION_CALL]

function identifier(name: string): any {
  return { type: 'Identifier', name }
}

function call(name = 'clean', nodehash = 'alias-call'): any {
  return {
    type: 'CallExpression',
    callee: identifier(name),
    _meta: { nodehash },
  }
}

function value(name: string): PrimitiveValue {
  return new PrimitiveValue('', name, name, 'string')
}

describe('function-call sanitizer group aliases', () => {
  describe('loader, matcher, cache and tag construction', () => {
    const originalGetRules = BasicRuleHandler.getRules
    const originalGetReady = BasicRuleHandler.getPreprocessReady
    let originalSanitizerMap: any
    let originalMatchMap: any
    let originalCallstackTags: any[]

    beforeEach(() => {
      originalSanitizerMap = SanitizerChecker.sanitizerMap
      originalMatchMap = SanitizerChecker.matchSanitizerResultMap
      originalCallstackTags = Array.from(SanitizerChecker.getCallstackSanitizerOfEntryPoint())
      SanitizerChecker.sanitizerMap = undefined
      SanitizerChecker.matchSanitizerResultMap = new Map()
      SanitizerChecker.getCallstackSanitizerOfEntryPoint().clear()
      BasicRuleHandler.getPreprocessReady = () => true
    })

    afterEach(() => {
      BasicRuleHandler.getRules = originalGetRules
      BasicRuleHandler.getPreprocessReady = originalGetReady
      SanitizerChecker.sanitizerMap = originalSanitizerMap
      SanitizerChecker.matchSanitizerResultMap = originalMatchMap
      const tags = SanitizerChecker.getCallstackSanitizerOfEntryPoint()
      tags.clear()
      originalCallstackTags.forEach((tag) => tags.add(tag))
    })

    function load(sanitizers: any): any[] {
      BasicRuleHandler.getRules = () => [{ sanitizers }]
      SanitizerChecker.sanitizerMap = undefined
      return SanitizerChecker.findAllSanitizers()
    }

    for (const group of GROUPS) {
      for (const flat of [false, true]) {
        it(`${group}: infers return and parameter scenarios in ${flat ? 'flat' : 'grouped'} rules`, () => {
          const entries = [
            { id: 'return', fsig: 'clean', from: 'P0', to: ['R', 'P0'] },
            { id: 'parameter', fsig: 'validate', from: 'P0', to: 'P0', args: ['0'] },
            { id: 'default', fsig: 'observe' },
          ]
          const rules = load(flat ? entries.map((item) => ({ ...item, sanitizerType: group })) : { [group]: entries })
          assert.deepStrictEqual(
            rules.map((item) => item.sanitizerType),
            Array(3).fill(FUNCTION_CALL)
          )
          assert.deepStrictEqual(
            rules.map((item) => item.sanitizerScenario),
            [FILTER, VALIDATE, DEFAULT]
          )
          assert.strictEqual(SanitizerChecker.findSanitizerByIds(['return'])[0], rules[0])
          assert.strictEqual(SanitizerChecker.findAllSanitizers()[0], rules[0])
        })
      }

      it(`${group}: loads all 26 compact official PHP entries without mutating their categories`, () => {
        const official = JSON.parse(fs.readFileSync(OFFICIAL_CONFIG, 'utf8'))
        const entries = official[0].sanitizers.FuncCallSanitizer
        entries.forEach(Object.freeze)
        Object.freeze(entries)
        const rules = load({ [group]: entries })
        assert.strictEqual(rules.length, 26)
        assert.strictEqual(entries[0].sanitizerType, 'PhpXSS')
        for (const rule of rules) {
          assert.strictEqual(rule.id, rule.fsig)
          assert.strictEqual(rule.sanitizerType, FUNCTION_CALL)
          assert.strictEqual(rule.sanitizerScenario, FILTER)
          assert.strictEqual(rule.args, undefined)
          assert.strictEqual(rule.target, undefined)
        }
      })

      it(`${group}: preserves explicit scenarios and selectors`, () => {
        const scenarios = [
          DEFAULT,
          FILTER,
          VALIDATE,
          'SANITIZER.CONFIG_BY_FUNCTIONCALL',
          'SANITIZER.CALLSTACK_HAS_FUNCTIONCALL',
        ]
        const rules = load({
          [group]: scenarios.map((sanitizerScenario, index) => ({
            id: String(index),
            fsig: 'clean',
            from: 'P0',
            to: 'R',
            target: 'P1',
            args: ['1'],
            sanitizerScenario,
          })),
        })
        assert.deepStrictEqual(
          rules.map((rule) => rule.sanitizerScenario),
          scenarios
        )
        rules.forEach((rule) => {
          assert.strictEqual(rule.target, 'P1')
          assert.deepStrictEqual(rule.args, ['1'])
        })
      })

      it(`${group}: keeps compact-rule defaults behind explicit routing and argument selections`, () => {
        const rules = load({
          [group]: [
            { fsig: 'filter', sanitizerType: 'PhpXSS', from: 'P0', to: 'R' },
            { fsig: 'validate', sanitizerType: 'PhpXSS', from: 'P0', to: 'P0', args: ['0'] },
            { fsig: 'arguments', sanitizerType: 'PhpXSS', args: ['0'] },
            { fsig: 'target', sanitizerType: 'PhpXSS', target: 'R' },
            { fsig: 'fromOnly', sanitizerType: 'PhpXSS', from: 'P0' },
            { fsig: 'explicitDefault', sanitizerType: 'PhpXSS', sanitizerScenario: DEFAULT },
          ],
        })
        assert.deepStrictEqual(
          rules.map((rule) => rule.sanitizerScenario),
          [FILTER, VALIDATE, DEFAULT, DEFAULT, DEFAULT, DEFAULT]
        )
      })

      it(`${group}: tags only the return value for a filter and only selected arguments for a validator`, () => {
        const rules = load({
          [group]: [
            { fsig: 'clean', from: 'P0', to: 'R' },
            { fsig: 'validate', from: 'P0', to: ['P1'], args: ['1'] },
          ],
        })
        const first = value('first')
        const second = value('second')
        const ret = value('return')
        const info = {
          callArgs: {
            args: [
              { index: 0, value: first },
              { index: 1, value: second },
            ],
          },
        }
        SanitizerChecker.checkAddOrDeleteFunctionCallSanitizer(rules, call(), {}, ret, info, null, [])
        assert.strictEqual(ret.taint.getSanitizerTags()[0]?.id, 'clean')
        assert.strictEqual(ret.taint.getSanitizerTags()[0]?.sanitizerType, FUNCTION_CALL)
        assert.strictEqual(first.taint.getSanitizerTags().length, 0)
        assert.strictEqual(second.taint.getSanitizerTags().length, 0)
        SanitizerChecker.checkAddOrDeleteFunctionCallSanitizer(
          rules,
          call('validate', 'validate-call'),
          {},
          ret,
          info,
          null,
          []
        )
        assert.strictEqual(first.taint.getSanitizerTags().length, 0)
        assert.strictEqual(second.taint.getSanitizerTags()[0]?.id, 'validate')
        assert.strictEqual(SanitizerChecker.getCallstackSanitizerOfEntryPoint().size, 0)
      })

      it(`${group}: matches direct rules, caches canonical results and rejects different names or arities`, () => {
        const rules = [{ id: 'clean', fsig: 'clean', sanitizerType: group, from: 'P0', to: 'R', argNum: 1 }]
        const info = { callArgs: { args: [{ index: 0, value: value('input') }] } }
        const node = call()
        const matched = SanitizerChecker.findMatchedSanitizerOfFunctionCall(rules, node, {}, null, info)
        assert.strictEqual(matched.length, 1)
        assert.strictEqual(matched[0].sanitizerType, FUNCTION_CALL)
        assert.strictEqual(matched[0].sanitizerScenario, FILTER)
        assert.strictEqual(SanitizerChecker.findMatchedSanitizerOfFunctionCall(rules, node, {}, null, info), matched)
        assert.deepStrictEqual(
          SanitizerChecker.findMatchedSanitizerOfFunctionCall(rules, call('other', 'other-call'), {}, null, info),
          []
        )
        assert.deepStrictEqual(
          SanitizerChecker.findMatchedSanitizerOfFunctionCall(rules, call('clean', 'wrong-arity'), {}, null, undefined),
          []
        )
        const tag = SanitizerChecker.assembleSanitizerTag(rules[0], node, [])
        assert.ok(tag instanceof SanitizerTag)
        assert.strictEqual(tag.sanitizerType, FUNCTION_CALL)
        assert.strictEqual(tag.sanitizerScenario, FILTER)
      })

      it(`${group}: respects calleeType and supports constructor calls`, () => {
        const rules = [{ id: 'typed', fsig: 'clean', sanitizerType: group, calleeType: 'Expected', to: 'R' }]
        const node = { type: 'NewExpression', callee: identifier('clean') }
        const closure = (type: string) => ({ sid: 'clean', rtype: { definiteType: identifier(type) } })
        assert.strictEqual(
          SanitizerChecker.findMatchedSanitizerOfFunctionCall(rules, node, closure('Expected'), null, undefined).length,
          1
        )
        assert.deepStrictEqual(
          SanitizerChecker.findMatchedSanitizerOfFunctionCall(rules, node, closure('Unrelated'), null, undefined),
          []
        )
      })
    }

    it('leaves binary, precondition and unknown types outside alias normalization', () => {
      const binary = {
        id: 'binary',
        sanitizerType: 'BinaryOperationSanitizer',
        operator: '==',
        sanitizerScenario: 'SANITIZER.VALIDATE_BY_BINARYOPERATION',
      }
      const unknown = { id: 'unknown', sanitizerType: 'funccallsanitizer', fsig: 'clean', to: 'R' }
      const precondition = {
        id: 'precondition',
        preconditionType: 'FunctionCallPrecondition',
        preconditionScenario: 'PRECONDITION.VALIDATE_BY_FUNCTIONCALL',
        fsig: 'clean',
        args: ['0'],
      }
      const rules = load([binary, unknown, precondition])
      assert.strictEqual(rules[0], binary)
      assert.strictEqual(rules[1], unknown)
      assert.strictEqual(rules[2], precondition)
      assert.deepStrictEqual(
        SanitizerChecker.findMatchedSanitizerOfFunctionCall(rules, call(), {}, null, undefined),
        []
      )
      const converted = toPreconditionAsSanitizer(precondition)
      const cached = SanitizerChecker.matchSanitizerResultMap.get('alias-call')
      const matched = SanitizerChecker.findMatchedSanitizerOfFunctionCall(
        [converted],
        call(),
        {},
        null,
        undefined,
        true
      )
      assert.strictEqual(matched[0].sanitizerScenario, VALIDATE)
      assert.strictEqual(SanitizerChecker.matchSanitizerResultMap.get('alias-call'), cached)
      assert.strictEqual(precondition.preconditionType, 'FunctionCallPrecondition')
    })

    it('retains grouped binary defaults and skips malformed groups', () => {
      const rules = load({
        BinaryOperationSanitizer: [{ id: 'binary', operator: '==' }],
        FuncCallSanitizer: null,
        Unknown: [],
      })
      assert.strictEqual(rules.length, 1)
      assert.strictEqual(rules[0].sanitizerType, 'BinaryOperationSanitizer')
      assert.strictEqual(rules[0].sanitizerScenario, DEFAULT)
    })

    it('does not load or match before preprocessing is ready', () => {
      BasicRuleHandler.getPreprocessReady = () => false
      assert.deepStrictEqual(load({ FuncCallSanitizer: [{ fsig: 'clean', to: 'R' }] }), [])
      assert.deepStrictEqual(
        SanitizerChecker.findMatchedSanitizerOfFunctionCall(
          [{ fsig: 'clean', sanitizerType: 'FuncCallSanitizer' }],
          call(),
          {},
          null,
          undefined
        ),
        []
      )
    })
  })

  describe('real YASA CLI scans', function () {
    this.timeout(180000)
    let artifacts: string
    let observer: string
    let officialSource: string
    const scans: Record<string, any> = {}
    const officialText = fs.readFileSync(OFFICIAL_CONFIG, 'utf8')
    const phpCode = `<?php
class AliasController {
  public function scan($request) {
$input = $_GET['input'];
printf(htmlspecialchars($input));
system(escapeshellarg($input));
mysqli_query($db, intval($input));
file_get_contents(basename($input));
printf($input);
system($input);
mysqli_query($db, $input);
file_get_contents($input);
htmlspecialchars('constant');
system($input);
system(htmlspecialchars($input));
  }
}
`

    before(() => {
      const parent = path.join(ROOT, 'logs/pr68-validation-artifacts')
      fs.mkdirSync(parent, { recursive: true })
      artifacts = fs.mkdtempSync(path.join(parent, 'run-'))
      observer = path.join(artifacts, 'observe-tags.cjs')
      // Observe the real tag insertion; the CLI's matcher, analyzer and findings are unchanged.
      fs.writeFileSync(
        observer,
        `
const fs = require('fs')
const Checker = require(${JSON.stringify(path.join(ROOT, 'src/checker/sanitizer/sanitizer-checker.ts'))})
const original = Checker.addSanitizerInSymbolValue
const tags = []
Checker.addSanitizerInSymbolValue = function (rule, node, value, stack) {
  const result = original.call(this, rule, node, value, stack)
  for (const tag of value?.taint?.getSanitizerTags() || []) {
    if (tag.node === node && tag.id === rule.id) tags.push({
      id: tag.id, sanitizerType: tag.sanitizerType, sanitizerScenario: tag.sanitizerScenario,
      line: node.loc?.start?.line, tainted: Boolean(value.taint.isTaintedRec)
    })
  }
  return result
}
process.once('exit', () => fs.writeFileSync(process.env.YASA_SANITIZER_TAG_OBSERVATION, JSON.stringify(tags, null, 2)))
`
      )
      officialSource = writeSource('official-source', 'controller.php', phpCode)
      console.log(`Sanitizer alias CLI evidence: ${artifacts}`)
    })

    after(() => {
      assert.strictEqual(fs.readFileSync(OFFICIAL_CONFIG, 'utf8'), officialText)
      if (artifacts) fs.writeFileSync(path.join(artifacts, 'summary.json'), JSON.stringify(scans, null, 2))
    })

    function scan(
      name: string,
      source: string,
      configFile: string,
      language: 'php' | 'javascript',
      checkers: string
    ): any {
      const report = path.join(artifacts, name)
      fs.mkdirSync(report)
      const output = path.join(report, 'cli.log')
      const tagFile = path.join(report, 'observed-tags.json')
      const args = [
        '--require',
        'tsx/cjs',
        '--require',
        observer,
        'src/main.ts',
        source,
        '--analyzer',
        language === 'php' ? 'PhpAnalyzer' : 'JavaScriptAnalyzer',
        '--language',
        language,
        '--checkerIds',
        checkers,
        '--ruleConfigFile',
        configFile,
        '--workerCount',
        '1',
        '--report',
        report,
      ]
      const fd = fs.openSync(output, 'w')
      let child
      try {
        child = spawnSync(process.execPath, args, {
          cwd: ROOT,
          timeout: 60000,
          stdio: ['ignore', fd, fd],
          env: { ...process.env, YASA_SANITIZER_TAG_OBSERVATION: tagFile },
        })
      } finally {
        fs.closeSync(fd)
      }
      assert.ifError(child.error)
      assert.strictEqual(child.status, 0, fs.readFileSync(output, 'utf8').slice(-6000))
      const scanSummary = JSON.parse(fs.readFileSync(path.join(report, 'scan_summary.json'), 'utf8'))
      assert.ok(scanSummary.entryPointCount > 0, 'the CLI must execute a real entry point')
      assert.ok(scanSummary.markedSourceCount > 0, 'the CLI must mark real taint sources')
      assert.ok(fs.existsSync(path.join(report, 'report.sarif')), fs.readFileSync(output, 'utf8').slice(-6000))
      const sarif = JSON.parse(fs.readFileSync(path.join(report, 'report.sarif'), 'utf8'))
      assert.strictEqual(sarif.version, '2.1.0')
      const results = sarif.runs.flatMap((run: any) => run.results ?? [])
      const observed = JSON.parse(fs.readFileSync(tagFile, 'utf8'))
      const summary = {
        results: results
          .map((result: any) => ({
            line: result.locations[0].physicalLocation.region.startLine,
            sink: result.sinkInfo.sinkRule,
            tags: result.matchedSanitizerTags ? JSON.parse(result.matchedSanitizerTags) : [],
          }))
          .sort((left: any, right: any) => left.line - right.line),
        observed,
      }
      scans[name] = summary
      return summary
    }

    function writeConfig(name: string, rules: any): string {
      const filename = path.join(artifacts, `${name}.json`)
      fs.writeFileSync(filename, JSON.stringify(rules, null, 2))
      return filename
    }

    function writeSource(name: string, filename: string, code: string): string {
      const directory = path.join(artifacts, name)
      fs.mkdirSync(directory)
      fs.writeFileSync(path.join(directory, filename), code)
      return directory
    }

    function changeGroup(rules: any[], group: string): any[] {
      return rules.map((rule) => ({ ...rule, sanitizers: { [group]: rule.sanitizers.FuncCallSanitizer } }))
    }

    it('attaches return tags in PhpAnalyzer with the untouched official PHP example and preserves its findings', () => {
      const source = officialSource
      const alias = scan('official-alias', source, OFFICIAL_CONFIG, 'php', 'taint_flow_php_input,sanitizer')
      const canonicalFile = writeConfig('official-canonical', changeGroup(JSON.parse(officialText), FUNCTION_CALL))
      const canonical = scan('official-canonical', source, canonicalFile, 'php', 'taint_flow_php_input,sanitizer')
      for (const result of [alias, canonical]) {
        assert.deepStrictEqual(
          [...new Set(result.observed.filter((tag: any) => tag.tainted).map((tag: any) => tag.id))].sort(),
          ['basename', 'escapeshellarg', 'htmlspecialchars', 'intval']
        )
        assert.ok(
          result.observed.every((tag: any) => tag.sanitizerType === FUNCTION_CALL && tag.sanitizerScenario === FILTER)
        )
        assert.deepStrictEqual(
          result.results.map((finding: any) => finding.line),
          [5, 6, 7, 8, 9, 10, 11, 12, 14, 15]
        )
        assert.ok(
          result.results.every((finding: any) => finding.tags.length === 0),
          'unlinked official sinks must not gain implicit sanitizer references'
        )
        assert.ok(
          result.results.some((finding: any) => finding.line === 14),
          'discarded sanitizer result must not suppress an unrelated raw sink'
        )
      }
      assert.deepStrictEqual(alias, canonical)
    })

    it('annotates only explicitly linked PHP flows, including negative controls for raw and wrong-category input', () => {
      const rules = JSON.parse(officialText)
      const sanitizers = rules[0].sanitizers.FuncCallSanitizer
      rules[0].sinks.FuncCallTaintSink.forEach((sink: any) => {
        sink.sanitizerIds = sanitizers
          .filter((sanitizer: any) => sanitizer.sanitizerType === 'ALL' || sanitizer.sanitizerType === sink.attribute)
          .map((sanitizer: any) => sanitizer.fsig)
      })
      const alias = scan(
        'linked-php-alias',
        officialSource,
        writeConfig('linked-php-alias', rules),
        'php',
        'taint_flow_php_input,sanitizer'
      )
      const canonical = scan(
        'linked-php-canonical',
        officialSource,
        writeConfig('linked-php-canonical', changeGroup(rules, FUNCTION_CALL)),
        'php',
        'taint_flow_php_input,sanitizer'
      )
      for (const result of [alias, canonical]) {
        const tagged = result.results.filter((finding: any) => finding.tags.length > 0)
        assert.deepStrictEqual(
          tagged.map((finding: any) => finding.line),
          [5, 6, 7, 8]
        )
        assert.deepStrictEqual(
          tagged.map((finding: any) => finding.tags[0].id),
          ['htmlspecialchars', 'escapeshellarg', 'intval', 'basename']
        )
        assert.ok(
          result.results.filter((finding: any) => finding.line >= 9).every((finding: any) => finding.tags.length === 0)
        )
      }
      assert.deepStrictEqual(alias, canonical)
    })

    for (const language of ['php', 'javascript'] as const) {
      it(`${language}: both group spellings suppress only linked sanitized values in the test checker`, () => {
        const code =
          language === 'php'
            ? `<?php
function run_parity() {
$input = $__taint_src;
__taint_sink(clean($input));
__taint_sink($input);
clean('constant');
__taint_sink($input);
__unlinked_sink(clean($input));
__wrong_sink(clean($input));
}
`
            : `function run_parity() {
const input = __taint_src;
__taint_sink(clean(input));
__taint_sink(input);
clean('constant');
__taint_sink(input);
__unlinked_sink(clean(input));
__wrong_sink(clean(input));
}
`
        const source = writeSource(`parity-${language}-source`, `parity.${language === 'php' ? 'php' : 'js'}`, code)
        const results = GROUPS.map((group) => {
          const rules = [
            {
              checkerIds: ['taint_flow_test'],
              sources: { TaintSource: [{ path: '__taint_src', scopeFile: 'all', scopeFunc: 'all' }] },
              sanitizers: { [group]: [{ fsig: 'clean', from: 'P0', to: ['R'], args: ['0'] }] },
              sinks: {
                FuncCallTaintSink: [
                  { fsig: '__taint_sink', args: ['0'], sanitizerIds: ['clean'] },
                  { fsig: '__unlinked_sink', args: ['0'] },
                  { fsig: '__wrong_sink', args: ['0'], sanitizerIds: ['different'] },
                ],
              },
            },
          ]
          const name = `parity-${language}-${group}`
          return scan(name, source, writeConfig(name, rules), language, 'taint_flow_test,sanitizer')
        })
        for (const result of results) {
          const offset = language === 'php' ? 2 : 1
          assert.deepStrictEqual(
            result.results.map((finding: any) => finding.line),
            [3, 5, 6, 7].map((line) => line + offset)
          )
          assert.ok(result.observed.some((tag: any) => tag.id === 'clean' && tag.tainted))
        }
        assert.deepStrictEqual(results[0], results[1])
      })
    }
  })
})
