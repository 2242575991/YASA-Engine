import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { after, before, describe, it } from 'mocha'

const PhpAnalyzer = require('../../src/engine/analyzer/php/common/php-analyzer')
const Config = require('../../src/config')
const {
  ValueUtil: { PrimitiveValue },
} = require('../../src/engine/util/value-util')
const { getGlobalSymbolTable, setGlobalSymbolTable } = require('../../src/util/global-registry')
const SymbolTableManager = require('../../src/engine/analyzer/common/symbol-table-manager')

const ROOT = path.resolve(__dirname, '../..')
const REPORT = path.join(ROOT, 'report/pr82-soundness')
const RULES = path.join(REPORT, 'rules.json')
const slash = (filename: string): string => filename.replace(/\\/g, '/')
const literal = (value: any): any => ({ type: 'Literal', value })
const primitive = (name: string): any => new PrimitiveValue('pr82', name, name)
const leaves = (value: any): any[] => (value?.vtype === 'union' ? value.value.flatMap(leaves) : [value])

/** Run the actual methods with controlled branch bodies and real analyzer values. */
function harness(): any {
  const analyzer = Object.create(PhpAnalyzer.prototype)
  Object.assign(analyzer, {
    _breakSignal: false,
    _throwSignal: false,
    _continueSignal: false,
    _returnSignal: false,
    topScope: { value: {} },
    processInstruction(scope: any, node: any, state: any) {
      return typeof node === 'function' ? node(scope, state) : node
    },
    saveVarInCurrentScope(scope: any, id: any, value: any) {
      scope.value[id.name] = value
    },
  })
  return analyzer
}

interface Scenario {
  name: string
  body: string
}

// Only marked sinks are expected findings. PHP inputs are analyzed, never executed.
const scenarios: Scenario[] = [
  {
    name: 'default_before_matching_tainted_case',
    body: `$cmd = 'safe';
switch ('exec') {
  default: $cmd = 'safe'; break;
  case 'exec': $cmd = $_GET['c']; break;
}
system($cmd); // finding`,
  },
  {
    name: 'default_before_matching_clean_case',
    body: `$cmd = 'safe';
switch ('exec') {
  default: $cmd = $_GET['c']; break;
  case 'exec': $cmd = 'safe'; break;
}
system($cmd);`,
  },
  {
    name: 'matching_case_falls_through_to_sink',
    body: `$cmd = $_GET['c'];
switch ('exec') {
  case 'exec': $unused = 'safe';
  case 'next': system($cmd); // finding
    break;
}`,
  },
  {
    name: 'matching_case_falls_through_to_assignment',
    body: `$cmd = 'safe';
switch ('exec') {
  case 'exec': $unused = 'safe';
  case 'next': $cmd = $_GET['c']; break;
}
system($cmd); // finding`,
  },
  {
    name: 'fallback_default_falls_through',
    body: `$cmd = 'safe';
switch ('missing') {
  default: $unused = 'safe';
  case 'next': $cmd = $_GET['c']; break;
}
system($cmd); // finding`,
  },
  {
    name: 'fallthrough_reaches_default',
    body: `switch ('exec') {
  case 'exec': $cmd = $_GET['c'];
  default: system($cmd); // finding
}`,
  },
  {
    name: 'first_duplicate_case_wins',
    body: `$cmd = 'safe';
switch ('exec') {
  case 'exec': $cmd = $_GET['c']; break;
  case 'exec': $cmd = 'safe'; break;
}
system($cmd); // finding`,
  },
  {
    name: 'break_prevents_fallthrough',
    body: `$cmd = 'safe';
switch ('exec') {
  case 'exec': break;
  default: $cmd = $_GET['c'];
}
system($cmd);`,
  },
  {
    name: 'switch_consumes_break',
    body: `switch ('exec') {
  case 'exec': $cmd = $_GET['c']; break;
  default: $cmd = 'safe';
}
system($cmd); // finding`,
  },
  {
    name: 'return_prevents_fallthrough',
    body: `switch ('exec') {
  case 'exec': return 'safe';
  default: system($_GET['c']);
}`,
  },
  {
    name: 'conditional_return_keeps_other_path',
    body: `switch ('exec') {
  case 'exec': if ($_GET['flag']) { return 'safe'; }
  default: system($_GET['c']); // finding
}`,
  },
  {
    name: 'callee_return_does_not_stop_switch',
    body: `switch ('exec') {
  case 'exec': $unused = pr82_helper();
  default: system($_GET['c']); // finding
}`,
  },
  {
    name: 'throw_prevents_fallthrough',
    body: `try {
  switch ('exec') {
    case 'exec': throw new Exception('safe');
    default: system($_GET['c']);
  }
} catch (Exception $e) { $unused = 'safe'; }`,
  },
  {
    name: 'no_match_without_default',
    body: `$cmd = 'safe';
switch ('missing') {
  case 'exec': $cmd = $_GET['c']; break;
}
system($cmd);`,
  },
  {
    name: 'numeric_literal_match',
    body: `switch (2) {
  default: break;
  case 2: system($_GET['c']); // finding
    break;
}`,
  },
  {
    name: 'unknown_discriminant_keeps_taint',
    body: `$cmd = 'safe';
switch ($_GET['action']) {
  case 'exec': $cmd = $_GET['c']; break;
  default: $unused = 'safe';
}
system($cmd); // finding`,
  },
  {
    name: 'catch_preserves_preexisting_taint',
    body: `$cmd = $_GET['c'];
try { $unused = 'safe'; }
catch (Exception $e) { $cmd = 'safe'; }
system($cmd); // finding`,
  },
  {
    name: 'catch_preserves_try_assignment',
    body: `$cmd = 'safe';
try { $cmd = $_GET['c']; }
catch (Exception $e) { $cmd = 'safe'; }
system($cmd); // finding`,
  },
  {
    name: 'later_catch_preserves_earlier_taint',
    body: `$cmd = 'safe';
try { $unused = 'safe'; }
catch (RuntimeException $e) { $cmd = $_GET['c']; }
catch (Exception $e) { $cmd = 'safe'; }
system($cmd); // finding`,
  },
  {
    name: 'later_catch_gets_original_throw',
    body: `try { throw new Exception($_GET['c']); }
catch (RuntimeException $first) { $unused = 'safe'; }
catch (Exception $second) { system($second); } // finding`,
  },
  {
    name: 'all_catches_get_original_throw',
    body: `try { throw new Exception($_GET['c']); }
catch (RuntimeException $first) { system($first); } // finding
catch (Exception $second) { system($second); } // finding`,
  },
  {
    name: 'catch_sibling_bindings_are_isolated',
    body: `$cmd = 'safe';
try { $unused = 'safe'; }
catch (RuntimeException $first) { $cmd = $_GET['c']; }
catch (Exception $second) { system($cmd); }`,
  },
  {
    name: 'nested_block_restores_function_binding',
    body: `$cmd = $_GET['c'];
if (true) {
  try { $unused = 'safe'; }
  catch (Exception $e) { $cmd = 'safe'; }
}
system($cmd); // finding`,
  },
  {
    name: 'finally_overrides_join',
    body: `$cmd = 'safe';
try { $cmd = $_GET['c']; }
catch (Exception $e) { $cmd = 'safe'; }
finally { $cmd = 'safe'; }
system($cmd);`,
  },
  {
    name: 'finally_sanitizes_join',
    body: `$cmd = 'safe';
try { $cmd = $_GET['c']; }
catch (Exception $e) { $cmd = 'safe'; }
finally { $cmd = escapeshellarg($cmd); }
system($cmd);`,
  },
  {
    name: 'finally_observes_join',
    body: `$cmd = 'safe';
try { $cmd = $_GET['c']; }
catch (Exception $e) { $cmd = 'safe'; }
finally { system($cmd); } // finding`,
  },
  {
    name: 'finally_can_introduce_taint',
    body: `$cmd = 'safe';
try { $unused = 'safe'; }
catch (Exception $e) { $cmd = 'safe'; }
finally { $cmd = $_GET['c']; }
system($cmd); // finding`,
  },
  {
    name: 'try_without_catch_keeps_assignment',
    body: `$cmd = 'safe';
try { $cmd = $_GET['c']; }
finally { $unused = 'safe'; }
system($cmd); // finding`,
  },
  {
    name: 'all_clean_branches',
    body: `$cmd = 'safe';
try { $cmd = 'safe'; }
catch (RuntimeException $e) { $cmd = 'safe'; }
catch (Exception $e) { $cmd = 'safe'; }
system($cmd);`,
  },
  {
    name: 'definitely_thrown_try_has_no_normal_fallthrough',
    body: `$cmd = 'safe';
try { $cmd = $_GET['c']; throw new Exception('safe'); }
catch (Exception $e) { $cmd = 'safe'; }
system($cmd);`,
  },
  {
    name: 'conditional_throw_keeps_normal_try_path',
    body: `$cmd = $_GET['c'];
try { if ($_GET['flag']) { throw new Exception('safe'); } }
catch (Exception $e) { $cmd = 'safe'; }
system($cmd); // finding`,
  },
  {
    name: 'catch_rethrow_does_not_starve_alternative',
    body: `try { throw new Exception($_GET['c']); }
catch (RuntimeException $first) { throw new Exception('safe'); }
catch (Exception $second) { system($second); } // finding`,
  },
  {
    name: 'post_try_snapshot_excludes_old_taint',
    body: `$cmd = $_GET['c'];
try { $cmd = 'safe'; }
catch (Exception $e) { $unused = 'safe'; }
system($cmd);`,
  },
  {
    name: 'finally_runs_after_return',
    body: `try { return 'safe'; }
finally { system($_GET['c']); } // finding`,
  },
  {
    name: 'return_skips_unreachable_sink_in_same_case',
    body: `switch ('exec') {
  case 'exec': return 'safe'; system($_GET['c']);
  default: break;
}`,
  },
]

function source(scenario: Scenario): string {
  return `<?php\nfunction pr82_helper() { return 'safe'; }\nfunction ${scenario.name}() {\n${scenario.body}\n}\n${scenario.name}();\n`
}

function expectedLines(code: string): number[] {
  return code.split('\n').flatMap((line, index) => (line.includes('// finding') ? [index + 1] : []))
}

describe('PHP switch and try/catch soundness', function () {
  this.timeout(120000)
  const savedConfig = { ...Config }

  before(function () {
    fs.mkdirSync(REPORT, { recursive: true })
    const rules = JSON.parse(fs.readFileSync(path.join(__dirname, 'rule_config.json'), 'utf8'))
    rules[0].sinks.FuncCallTaintSink[0].fsig = 'system'
    fs.writeFileSync(RULES, JSON.stringify(rules))
  })

  after(function () {
    Object.assign(Config, savedConfig)
  })

  describe('method-level branch state', function () {
    let savedSymbolTable: any
    before(function () {
      savedSymbolTable = getGlobalSymbolTable()
      setGlobalSymbolTable(new SymbolTableManager())
    })
    after(function () {
      setGlobalSymbolTable(savedSymbolTable)
    })

    it('prefers a matching literal case over an earlier default and keeps strict literal comparison', function () {
      const analyzer = harness()
      const visited: string[] = []
      const cases = [
        { test: null, body: () => visited.push('default') },
        { test: literal('2'), body: () => visited.push('string') },
        {
          test: literal(2),
          body: () => {
            visited.push('number')
            analyzer._breakSignal = true
          },
        },
      ]
      analyzer.processSwitchStatement({}, { discriminant: literal(2), cases }, {})
      assert.deepStrictEqual(visited, ['number'])
      assert.strictEqual(analyzer._breakSignal, false)
    })

    for (const signal of ['_breakSignal', '_returnSignal', '_throwSignal', '_continueSignal']) {
      it(`stops fallthrough at ${signal} and consumes only break`, function () {
        const analyzer = harness()
        const visited: number[] = []
        const cases = [0, 1, 2].map((index) => ({
          test: literal(index),
          body: () => {
            visited.push(index)
            if (index === 1) analyzer[signal] = true
          },
        }))
        analyzer.processSwitchStatement({}, { discriminant: literal(0), cases }, {})
        assert.deepStrictEqual(visited, [0, 1])
        assert.strictEqual(analyzer[signal], signal !== '_breakSignal')
      })
    }

    it('joins ancestor bindings and starts each catch at the post-try snapshot', function () {
      const analyzer = harness()
      const original = primitive('original')
      const fromTry = primitive('try')
      const fromCatch = primitive('catch')
      const caller = { qid: 'caller', value: { cmd: original } }
      const fn = {
        qid: 'function',
        value: { cmd: original },
        ast: { fdef: {} },
        parent: caller,
      }
      const block = { qid: 'block', value: {}, parent: fn }
      const seen: any[] = []
      analyzer.processTryStatement(
        block,
        {
          body: () => {
            fn.value.cmd = fromTry
          },
          handlers: [
            {
              body: () => {
                seen.push(fn.value.cmd)
                fn.value.cmd = fromCatch
              },
            },
            {
              body: () => {
                seen.push(fn.value.cmd)
              },
            },
          ],
        },
        {}
      )
      assert.deepStrictEqual(seen, [fromTry, fromTry])
      assert.deepStrictEqual(new Set(leaves(fn.value.cmd)), new Set([fromTry, fromCatch]))
      assert.strictEqual(caller.value.cmd, original)
    })

    it('deduplicates unchanged bindings instead of wrapping them in unions', function () {
      const analyzer = harness()
      const value = primitive('unchanged')
      const scope = { qid: 'scope', value: { cmd: value } }
      analyzer.processTryStatement(scope, { body: () => {}, handlers: [{ body: () => {} }] }, {})
      assert.strictEqual(scope.value.cmd, value)
    })

    it('shares all thrown alternatives with every catch and restores the outer throw stack', function () {
      const analyzer = harness()
      const values = [primitive('first'), primitive('second')]
      const pending = [primitive('outer')]
      const state = { throwstack: pending }
      const scope = { qid: 'scope', value: {} }
      const caught: any[] = []
      analyzer.processTryStatement(
        scope,
        {
          body: (_scope: any, current: any) => {
            current.throwstack.push(...values)
          },
          handlers: ['first', 'second'].map((name) => ({
            parameter: [
              {
                type: 'VariableDeclaration',
                _meta: { catchTypes: ['Exception'] },
                id: { name },
              },
            ],
            body: (current: any) => caught.push(current.value[name]),
          })),
        },
        state
      )
      for (const value of caught) assert.deepStrictEqual(new Set(leaves(value)), new Set(values))
      assert.strictEqual(state.throwstack, pending)
      assert.strictEqual(pending.length, 1)
    })

    it('does not leak caught values into a later try or a sibling catch', function () {
      const analyzer = harness()
      const thrown = primitive('thrown')
      const scope: any = { qid: 'scope', value: {} }
      const state: any = {}
      analyzer.processTryStatement(
        scope,
        {
          body: (_scope: any, current: any) => {
            current.throwstack.push(thrown)
          },
          handlers: [
            {
              body: (current: any) => {
                current.value.first = thrown
              },
            },
            {
              body: (current: any) => assert.strictEqual(current.value.first, undefined),
            },
          ],
        },
        state
      )
      assert.strictEqual(state.throwstack, undefined)
      analyzer.processTryStatement(
        scope,
        {
          body: (_scope: any, current: any) => assert.deepStrictEqual(current.throwstack, []),
        },
        state
      )
      assert.strictEqual(state.throwstack, undefined)
    })

    it('runs finally after the join even when a branch has an abrupt completion', function () {
      const analyzer = harness()
      const fromTry = primitive('try-value')
      const fromCatch = primitive('catch-value')
      const clean = primitive('finally-clean')
      const scope: any = { qid: 'scope', value: {} }
      analyzer.processTryStatement(
        scope,
        {
          body: () => {
            scope.value.cmd = fromTry
          },
          handlers: [
            {
              body: () => {
                scope.value.cmd = fromCatch
                analyzer._returnSignal = true
              },
            },
          ],
          finalizer: () => {
            assert.strictEqual(analyzer._returnSignal, false)
            assert.deepStrictEqual(new Set(leaves(scope.value.cmd)), new Set([fromTry, fromCatch]))
            scope.value.cmd = clean
          },
        },
        {}
      )
      assert.strictEqual(scope.value.cmd, clean)
    })
  })

  describe('native PHP analyzer', function () {
    for (const scenario of scenarios) {
      it(scenario.name, async function () {
        Object.assign(Config, {
          ruleConfigFile: RULES,
          checkerIds: ['taint_flow_test', 'sanitizer'],
          checkerPackIds: [],
          language: 'php',
          maindirPrefix: slash(ROOT) + '/',
          entryPointMode: 'BOTH',
          reportDir: REPORT,
          workerCount: 1,
        })
        const filename = slash(path.join(REPORT, `${scenario.name}.php`))
        const code = source(scenario)
        fs.writeFileSync(filename, code)
        const analyzer = new PhpAnalyzer({
          ...Config,
          examineIssues: true,
          checkers: { taint_flow_test: true, sanitizer: true },
          mode: { intra: true },
          sanity: true,
        })
        const result = await analyzer.analyzeSingleFile(code, filename)
        const findings = result?.taintflow || result?.taint_flow_test || []
        const actual = [...new Set(findings.map((finding: any) => finding.node.loc.start.line))].sort()
        assert.deepStrictEqual(actual, expectedLines(code).sort())
        if (!expectedLines(code).length) assert.strictEqual(findings.length, 0)
      })
    }
  })

  it('scans every fixture through src/main.ts and verifies exact SARIF sinks and source traces', function () {
    const input = path.join(REPORT, 'cli-input')
    const output = path.join(REPORT, 'cli-output')
    fs.mkdirSync(input, { recursive: true })
    const expected: string[] = []
    const sources = new Map<string, number[]>()
    for (const scenario of scenarios) {
      const code = source(scenario)
      const filename = `${scenario.name}.php`
      fs.writeFileSync(path.join(input, filename), code)
      expected.push(...expectedLines(code).map((line) => `${filename}:${line}`))
      sources.set(
        filename,
        code.split('\n').flatMap((line, index) => (line.includes('$_GET') ? [index + 1] : []))
      )
    }
    const run = spawnSync(
      process.execPath,
      [
        '--require',
        'tsx/cjs',
        path.join(ROOT, 'src/main.ts'),
        input,
        '--analyzer',
        'PhpAnalyzer',
        '--language',
        'php',
        '--ruleConfigFile',
        RULES,
        '--checkerIds',
        'taint_flow_test,sanitizer',
        '--report',
        output,
        '--workerCount',
        '1',
      ],
      {
        cwd: ROOT,
        encoding: 'utf8',
        timeout: 120000,
        maxBuffer: 16 * 1024 * 1024,
      }
    )
    fs.writeFileSync(path.join(REPORT, 'cli.log'), (run.stdout || '') + (run.stderr || ''))
    assert.ifError(run.error)
    assert.strictEqual(run.status, 0, run.stderr || run.stdout)
    const sarifFiles = fs.readdirSync(output).filter((filename) => filename.endsWith('.sarif'))
    assert.ok(sarifFiles.length, 'The CLI must produce SARIF')
    const actual: string[] = []
    for (const filename of sarifFiles) {
      const sarif = JSON.parse(fs.readFileSync(path.join(output, filename), 'utf8'))
      assert.strictEqual(sarif.version, '2.1.0')
      for (const result of sarif.runs.flatMap((run: any) => run.results || [])) {
        const sink = result.locations[0].physicalLocation
        const name = slash(decodeURIComponent(sink.artifactLocation.uri)).split('/').pop()!
        const sinkLine = sink.region.startLine
        actual.push(`${name}:${sinkLine}`)
        const traces = (result.codeFlows || []).flatMap((flow: any) =>
          flow.threadFlows.flatMap((thread: any) => thread.locations.map((item: any) => item.location.physicalLocation))
        )
        const sameFile = (trace: any): boolean =>
          slash(decodeURIComponent(trace?.artifactLocation?.uri || ''))
            .split('/')
            .pop() === name
        assert.ok(
          traces.some((trace: any) => sameFile(trace) && sources.get(name)?.includes(trace?.region?.startLine)),
          `${name}: missing source trace`
        )
        assert.ok(
          traces.some((trace: any) => sameFile(trace) && trace?.region?.startLine === sinkLine),
          `${name}: missing sink trace`
        )
      }
    }
    fs.writeFileSync(path.join(REPORT, 'cli-expectations.json'), JSON.stringify({ expected, actual }, null, 2))
    assert.deepStrictEqual([...new Set(actual)].sort(), expected.sort())
  })
})
