import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { execFileSync } from 'child_process'
import { after, before, describe, it } from 'mocha'
import {
  getPhpInclusion,
  PHP_INCLUSION_NAMES,
  PhpFileInclusionGuards,
} from '../../src/checker/taint/php/php-file-inclusion-guards'
import type { PhpNode } from '../../src/checker/taint/php/php-file-inclusion-guards'

const { Parser } = require('@ant-yasa/uast-parser-php')
const ROOT = path.resolve(__dirname, '../..')
const CHECKER_ID = 'taint_flow_php_file_inclusion'
const PACK_ID = 'taint-flow-php-file-inclusion'
const RULE_FILE = path.join(ROOT, 'resource/example-rule-config/rule_config_php_file_inclusion.json')

type Case = { name: string; code: string; safe: boolean }
const source = "$p = $_GET['page']; "
const strict = "if (!in_array($p, ['home', 'about'], true)) { exit; } "
const canonical = "$base = __DIR__ . '/views'; $real = realpath($base . '/' . $p); "
const token = "if (!preg_match('/^[a-zA-Z0-9_-]+$/', $p)) { return; } "

// All fixtures are parsed and statically analyzed. No PHP program or inclusion is executed.
const CASES: Case[] = [
  ...PHP_INCLUSION_NAMES.flatMap((name) => [
    { name: `${name} direct input`, code: `${name} $_GET['page'];`, safe: false },
    { name: `${name} parenthesized alias`, code: source + `${name}($p);`, safe: false },
  ]),
  { name: 'static literal', code: "include 'home.php';", safe: true },
  { name: 'static magic directory', code: "include __DIR__ . '/views/home.php';", safe: true },
  {
    name: 'constant allowlist map',
    code: source + "$pages = ['home' => __DIR__ . '/home.php', 'about' => '/views/about.php']; include $pages[$p];",
    safe: true,
  },
  {
    name: 'constant indexed array',
    code: source + "$pages = ['home.php', 'about.php']; include $pages[$p];",
    safe: true,
  },
  {
    name: 'allowlist map alias',
    code: source + "$pages = ['home' => 'home.php']; $copy = $pages; include $copy[$p];",
    safe: true,
  },
  { name: 'tainted map value', code: source + "$pages = ['home' => $p]; include $pages[$p];", safe: false },
  {
    name: 'mutated map',
    code: source + "$pages = ['home' => 'home.php']; $pages[$p] = $_POST['file']; include $pages[$p];",
    safe: false,
  },
  {
    name: 'reassigned map',
    code: source + "$pages = ['home' => 'home.php']; $pages = $_POST['pages']; include $pages[$p];",
    safe: false,
  },
  {
    name: 'map passed to unknown mutator',
    code: source + "$pages = ['home' => 'home.php']; mutate($pages); include $pages[$p];",
    safe: false,
  },
  { name: 'strict allowlist exit', code: source + strict + 'include $p;', safe: true },
  { name: 'strict allowlist return', code: source + strict.replace('exit;', 'return;') + 'require $p;', safe: true },
  {
    name: 'strict allowlist throw',
    code: source + strict.replace('exit;', 'throw new Exception();') + 'include $p;',
    safe: true,
  },
  { name: 'strict allowlist die', code: source + strict.replace('exit;', 'die();') + 'include $p;', safe: true },
  {
    name: 'strict allowlist positive branch',
    code: source + "if (in_array($p, ['home', 'about'], true)) { include $p; }",
    safe: true,
  },
  {
    name: 'strict allowlist else rejection',
    code: source + "if (in_array($p, ['home'], true)) {} else { exit; } include $p;",
    safe: true,
  },
  {
    name: 'allowlist constant array variable',
    code: source + "$allowed = ['home', 'about']; if (!in_array($p, $allowed, true)) { exit; } include $p;",
    safe: true,
  },
  { name: 'allowlist stable value alias', code: source + '$alias = $p; ' + strict + 'include $alias;', safe: true },
  {
    name: 'allowlist copied before reassignment',
    code: source + strict + "$safe = $p; $p = $_POST['page']; include $safe;",
    safe: true,
  },
  {
    name: 'allowlist missing strict flag',
    code: source + "if (!in_array($p, ['home', 'about'])) { exit; } include $p;",
    safe: false,
  },
  {
    name: 'allowlist false strict flag',
    code: source + "if (!in_array($p, ['home', 'about'], false)) { return; } include $p;",
    safe: false,
  },
  {
    name: 'allowlist no terminating rejection',
    code: source + "if (!in_array($p, ['home'], true)) { echo 'denied'; } include $p;",
    safe: false,
  },
  {
    name: 'allowlist only one branch terminates',
    code: source + "if (!in_array($p, ['home'], true)) { if ($_GET['stop']) { exit; } } include $p;",
    safe: false,
  },
  { name: 'allowlist late check', code: source + 'include $p; ' + strict, safe: false },
  {
    name: 'allowlist checked variable reassigned',
    code: source + strict + "$p = $_POST['page']; include $p;",
    safe: false,
  },
  {
    name: 'allowlist checks other variable',
    code: source + "$other = $_POST['page']; if (!in_array($other, ['home'], true)) { exit; } include $p;",
    safe: false,
  },
  {
    name: 'allowlist tainted list',
    code: source + "if (!in_array($p, [$_POST['allowed']], true)) { exit; } include $p;",
    safe: false,
  },
  { name: 'allowlist sibling branch', code: source + "if ($_GET['gate']) { " + strict + '} include $p;', safe: false },
  {
    name: 'allowlist unrelated OR term',
    code: source + "if (in_array($p, ['home'], true) || $_GET['gate']) { include $p; }",
    safe: false,
  },
  {
    name: 'allowlist by-reference alias',
    code: source + strict + "$ref =& $p; $ref = $_POST['page']; include $p;",
    safe: false,
  },
  { name: 'allowlist unknown call after check', code: source + strict + 'mutate(); include $p;', safe: false },
  {
    name: 'allowlist condition writes checked value',
    code: source + "if (!in_array($p, ['home'], true) || (($p = $_POST['page']) && false)) { exit; } include $p;",
    safe: false,
  },
  {
    name: 'basename static base extension',
    code: source + "include __DIR__ . '/views/' . basename($p) . '.php';",
    safe: true,
  },
  { name: 'basename fixed relative directory', code: source + "require 'views/' . basename($p) . '.php';", safe: true },
  {
    name: 'basename intermediate variable',
    code: source + "$name = basename($p); include __DIR__ . '/views/' . $name . '.php';",
    safe: true,
  },
  { name: 'basename alone', code: source + 'include basename($p);', safe: false },
  { name: 'basename extension without directory', code: source + "include basename($p) . '.php';", safe: false },
  {
    name: 'basename dynamic base',
    code: source + "include $_POST['base'] . '/' . basename($p) . '.php';",
    safe: false,
  },
  { name: 'basename prefix after input', code: source + "include basename($p) . '/views/file.php';", safe: false },
  {
    name: 'basename second raw component',
    code: source + "include __DIR__ . '/views/' . basename($p) . $_POST['suffix'] . '.php';",
    safe: false,
  },
  { name: 'basename wrapper prefix', code: source + "include 'php://' . basename($p) . '.php';", safe: false },
  { name: 'static prefix without confinement', code: source + "include __DIR__ . '/' . $p;", safe: false },
  { name: 'substring replacement', code: source + "include str_replace('../', '', $p);", safe: false },
  {
    name: 'replacement with fixed prefix',
    code: source + "include __DIR__ . '/views/' . str_replace('../', '', $p) . '.php';",
    safe: false,
  },
  {
    name: 'canonical root starts-with rejection',
    code:
      source +
      canonical +
      'if ($real === false || !str_starts_with($real, realpath($base) . DIRECTORY_SEPARATOR)) { exit; } include $real;',
    safe: true,
  },
  {
    name: 'canonical root strict strpos rejection',
    code:
      source + canonical + 'if (strpos($real, realpath($base) . DIRECTORY_SEPARATOR) !== 0) { return; } include $real;',
    safe: true,
  },
  {
    name: 'canonical root positive branch',
    code: source + canonical + 'if (str_starts_with($real, realpath($base) . DIRECTORY_SEPARATOR)) { include $real; }',
    safe: true,
  },
  {
    name: 'canonical root prefix variable',
    code:
      source +
      canonical +
      '$root = realpath($base) . DIRECTORY_SEPARATOR; if (!str_starts_with($real, $root)) { throw new Exception(); } include $real;',
    safe: true,
  },
  {
    name: 'canonical root strict zero positive branch',
    code: source + canonical + 'if (0 === strpos($real, realpath($base) . DIRECTORY_SEPARATOR)) { include $real; }',
    safe: true,
  },
  {
    name: 'canonical root missing boundary',
    code: source + canonical + 'if (!str_starts_with($real, realpath($base))) { exit; } include $real;',
    safe: false,
  },
  {
    name: 'canonical root loose strpos zero',
    code:
      source + canonical + 'if (strpos($real, realpath($base) . DIRECTORY_SEPARATOR) != 0) { exit; } include $real;',
    safe: false,
  },
  {
    name: 'canonical root untrusted root',
    code:
      source +
      canonical +
      "if (!str_starts_with($real, realpath($_POST['base']) . DIRECTORY_SEPARATOR)) { exit; } include $real;",
    safe: false,
  },
  {
    name: 'canonical root noncanonical candidate',
    code: source + canonical + 'if (!str_starts_with($p, realpath($base) . DIRECTORY_SEPARATOR)) { exit; } include $p;',
    safe: false,
  },
  {
    name: 'canonical root checked path reassigned',
    code:
      source +
      canonical +
      "if (!str_starts_with($real, realpath($base) . DIRECTORY_SEPARATOR)) { exit; } $real = $_POST['file']; include $real;",
    safe: false,
  },
  {
    name: 'canonical root original path included',
    code:
      source + canonical + 'if (!str_starts_with($real, realpath($base) . DIRECTORY_SEPARATOR)) { exit; } include $p;',
    safe: false,
  },
  {
    name: 'canonical root no terminating rejection',
    code:
      source +
      canonical +
      "if (!str_starts_with($real, realpath($base) . DIRECTORY_SEPARATOR)) { echo 'denied'; } include $real;",
    safe: false,
  },
  {
    name: 'strict regex fixed directory',
    code: source + token + "include __DIR__ . '/views/' . $p . '.php';",
    safe: true,
  },
  {
    name: 'strict regex strict result',
    code:
      source + "if (preg_match('/^[a-zA-Z0-9_-]+$/D', $p) !== 1) { exit; } include __DIR__ . '/views/' . $p . '.php';",
    safe: true,
  },
  {
    name: 'regex failure check still permits nonmatch',
    code: source + "if (preg_match('/^[a-zA-Z0-9_-]+$/', $p) === false) { exit; } include 'views/' . $p . '.php';",
    safe: false,
  },
  {
    name: 'strict regex positive branch',
    code: source + "if (preg_match('/^[a-zA-Z0-9_-]+$/', $p)) { include 'views/' . $p . '.php'; }",
    safe: true,
  },
  { name: 'strict regex without fixed directory', code: source + token + 'include $p;', safe: false },
  {
    name: 'strict regex missing end anchor',
    code: source + "if (!preg_match('/^[a-zA-Z0-9_-]+/', $p)) { exit; } include 'views/' . $p . '.php';",
    safe: false,
  },
  {
    name: 'strict regex multiline flag',
    code: source + "if (!preg_match('/^[a-zA-Z0-9_-]+$/m', $p)) { exit; } include 'views/' . $p . '.php';",
    safe: false,
  },
  {
    name: 'strict regex permissive class',
    code: source + "if (!preg_match('/^[a-zA-Z0-9_.-]+$/', $p)) { exit; } include 'views/' . $p . '.php';",
    safe: false,
  },
  {
    name: 'strict regex no terminating rejection',
    code: source + "if (!preg_match('/^[a-zA-Z0-9_-]+$/', $p)) { echo 'denied'; } include 'views/' . $p . '.php';",
    safe: false,
  },
  {
    name: 'strict regex reassigned input',
    code: source + token + "$p = $_POST['file']; include 'views/' . $p . '.php';",
    safe: false,
  },
  {
    name: 'switch constant dispatch',
    code: source + "switch ($p) { case 'home': $f = 'home.php'; break; default: $f = 'about.php'; } include $f;",
    safe: true,
  },
  {
    name: 'switch rejecting default',
    code: source + "switch ($p) { case 'home': $f = 'home.php'; break; default: exit; } include $f;",
    safe: true,
  },
  {
    name: 'switch missing default retains taint',
    code: source + "$f = $_POST['file']; switch ($p) { case 'home': $f = 'home.php'; break; } include $f;",
    safe: false,
  },
  {
    name: 'switch tainted default',
    code: source + "switch ($p) { case 'home': $f = 'home.php'; break; default: $f = $_POST['file']; } include $f;",
    safe: false,
  },
  {
    name: 'switch break is not rejection',
    code: source + "switch ($p) { default: if (!in_array($p, ['home'], true)) { break; } } include $p;",
    safe: false,
  },
  {
    name: 'switch break preserves its own assignments',
    code:
      source +
      "$f = 'home.php'; switch ($p) { default: if ($_GET['gate']) { $f = $_POST['file']; break; } else { exit; } } include $f;",
    safe: false,
  },
  {
    name: 'match constant dispatch',
    code: source + "include match ($p) { 'home' => 'home.php', default => 'about.php' };",
    safe: true,
  },
  {
    name: 'match no default static arms',
    code: source + "$f = match ($p) { 'home' => 'home.php', 'about' => 'about.php' }; include $f;",
    safe: true,
  },
  {
    name: 'match tainted arm',
    code: source + "include match ($p) { 'home' => 'home.php', default => $_POST['file'] };",
    safe: false,
  },
  {
    name: 'if all branches constant dispatch',
    code: source + "if ($p === 'home') { $f = 'home.php'; } else { $f = 'about.php'; } include $f;",
    safe: true,
  },
  {
    name: 'tainted wrapper scheme input',
    code: "$p = $_GET['scheme'] . '://' . $_GET['path']; include $p;",
    safe: false,
  },
]

function inclusions(root: PhpNode): PhpNode[] {
  const result: PhpNode[] = []
  const seen = new Set<object>()
  function visit(node: any): void {
    if (!node || typeof node !== 'object' || seen.has(node)) return
    seen.add(node)
    if (getPhpInclusion(node)) result.push(node)
    for (const [key, value] of Object.entries(node)) {
      if (['parent', 'loc', '_meta'].includes(key)) continue
      if (Array.isArray(value)) value.forEach(visit)
      else visit(value)
    }
  }
  visit(root)
  return result
}

describe('PHP file inclusion checker', function () {
  this.timeout(120000)
  const parser = new Parser()
  before(async () => {
    await parser.init()
  })

  describe('real PHP UAST and safety proofs', () => {
    for (const name of PHP_INCLUSION_NAMES) {
      it(`probes ${name} ImportExpression metadata and dynamicFrom`, () => {
        const ast = parser.parse(`<?php ${name} $_GET['page'];`, { sourcefile: 'probe.php' })
        const node = ast.body[0].expression
        assert.strictEqual(node.type, 'ImportExpression')
        assert.strictEqual(getPhpInclusion(node)?.name, name)
        assert.strictEqual(node.from._meta.dynamicFrom.type, 'MemberAccess')
      })
    }
    for (const fixture of CASES) {
      it(`${fixture.safe ? 'proves safe' : 'retains risk'}: ${fixture.name}`, () => {
        const ast = parser.parse(`<?php ${fixture.code}`, { sourcefile: 'guard.php' })
        const nodes = inclusions(ast)
        assert.strictEqual(nodes.length, 1, 'fixture must contain one inclusion sink')
        const guards = new PhpFileInclusionGuards()
        guards.analyze(ast)
        assert.strictEqual(guards.isSafe(nodes[0]), fixture.safe)
      })
    }
    it('keeps a late guard local to subsequent sinks', () => {
      const ast = parser.parse('<?php ' + source + 'include $p; ' + strict + 'include $p;')
      const guards = new PhpFileInclusionGuards()
      guards.analyze(ast)
      assert.deepStrictEqual(
        inclusions(ast).map((node) => guards.isSafe(node)),
        [false, true]
      )
    })
    it('isolates function scope from a same-named checked variable', () => {
      const ast = parser.parse('<?php ' + source + strict + 'function render($p) { include $p; }')
      const guards = new PhpFileInclusionGuards()
      guards.analyze(ast)
      assert.strictEqual(guards.isSafe(inclusions(ast)[0]), false)
    })
    it('invalidates checks across another PHP inclusion', () => {
      const ast = parser.parse('<?php ' + source + strict + "include 'prelude.php'; include $p;")
      const guards = new PhpFileInclusionGuards()
      guards.analyze(ast)
      assert.deepStrictEqual(
        inclusions(ast).map((node) => guards.isSafe(node)),
        [true, false]
      )
    })
    it('supports a call-shaped inclusion without changing the original AST', () => {
      const call = {
        type: 'CallExpression',
        callee: { type: 'Identifier', name: 'require_once' },
        arguments: [{ type: 'Identifier', name: 'page' }],
      }
      const guards = new PhpFileInclusionGuards()
      guards.analyze({ type: 'CompileUnit', body: [{ type: 'ExpressionStatement', expression: call }] })
      assert.strictEqual(getPhpInclusion(call)?.name, 'require_once')
      assert.strictEqual(guards.isSafe(call), false)
      assert.strictEqual(call.type, 'CallExpression')
      assert.strictEqual(
        getPhpInclusion({ type: 'CallExpression', callee: { type: 'Identifier', name: 'readfile' }, arguments: [] }),
        undefined
      )
    })
  })

  describe('registration and fallback', () => {
    it('registers checker and pack immediately after the requested anchors', () => {
      const checkers = JSON.parse(fs.readFileSync(path.join(ROOT, 'resource/checker/checker-config.json'), 'utf8'))
      const packs = JSON.parse(fs.readFileSync(path.join(ROOT, 'resource/checker/checker-pack-config.json'), 'utf8'))
      assert.strictEqual(
        checkers[checkers.findIndex((entry: any) => entry.checkerId === 'beego-entrypoint-collect-checker') + 1]
          .checkerId,
        CHECKER_ID
      )
      assert.strictEqual(
        packs[packs.findIndex((entry: any) => entry.checkerPackId === 'antql-dataflow-inner') + 1].checkerPackId,
        PACK_ID
      )
      assert.deepStrictEqual(packs.find((entry: any) => entry.checkerPackId === PACK_ID).checkerIds, [CHECKER_ID])
      assert.ok(
        !packs.find((entry: any) => entry.checkerPackId === 'taint-flow-php-default').checkerIds.includes(CHECKER_ID)
      )
    })
    it('ships four explicit CWE-98 argument-zero rules', () => {
      const [rule] = JSON.parse(fs.readFileSync(RULE_FILE, 'utf8'))
      assert.deepStrictEqual(rule.checkerIds, [CHECKER_ID])
      assert.deepStrictEqual(
        rule.sinks.FuncCallTaintSink.map((entry: any) => entry.fsig),
        [...PHP_INCLUSION_NAMES]
      )
      for (const sink of rule.sinks.FuncCallTaintSink) {
        assert.deepStrictEqual(sink.args, [0])
        assert.strictEqual(sink.attribute, 'CWE-98')
      }
    })
  })

  describe('engine integration and SARIF', () => {
    const Config = require('../../src/config')
    const { execute } = require('../../src/interface/starter')
    const originalConfig = { ...Config }
    let testRoot: string
    let results: any[]
    let summary: any

    before(async () => {
      fs.mkdirSync(path.join(ROOT, 'report'), { recursive: true })
      testRoot = fs.mkdtempSync(path.join(ROOT, 'report/php-file-inclusion-'))
      const sourceDir = path.join(testRoot, 'source')
      fs.mkdirSync(sourceDir)
      for (let index = 0; index < CASES.length; index++) {
        fs.writeFileSync(path.join(sourceDir, `case_${index}.php`), `<?php\n${CASES[index].code}\n`)
      }
      fs.writeFileSync(
        path.join(sourceDir, 'standalone.php'),
        '<?php function render_inclusion($page) { include $page; }'
      )
      fs.writeFileSync(
        path.join(sourceDir, 'uncapped.php'),
        '<?php\n' + Array.from({ length: 36 }, (_, index) => `include $_GET['page_${index}'];`).join('\n')
      )
      Object.assign(Config, {
        dumpCG: false,
        dumpAllCG: false,
        dumpAST: false,
        dumpAllAST: false,
        single: false,
        checkerIds: [],
        checkerPackIds: [],
        ruleConfigFile: '',
        reportDir: '',
        language: undefined,
        uastSDKPath: undefined,
        entryPointMode: 'BOTH',
        taintTraceOutputStrategy: 'callstack-only',
      })
      const reportDir = path.join(testRoot, 'output')
      await execute(null, [sourceDir, '--checkerPackIds', PACK_ID, '--language', 'php', '--report', reportDir])
      const sarif = JSON.parse(fs.readFileSync(path.join(reportDir, 'report.sarif'), 'utf8'))
      results = sarif.runs.flatMap((run: any) => run.results || [])
      summary = JSON.parse(fs.readFileSync(path.join(reportDir, 'scan_summary.json'), 'utf8'))
    })

    after(() => {
      for (const key of Object.keys(Config)) if (!(key in originalConfig)) delete Config[key]
      Object.assign(Config, originalConfig)
      if (testRoot) fs.rmSync(testRoot, { recursive: true, force: true })
    })

    function forFile(name: string): any[] {
      return results.filter((finding) =>
        finding.locations?.some(
          (location: any) =>
            location.physicalLocation?.artifactLocation?.uri?.replace(/\\/g, '/').endsWith('/' + name) ||
            location.physicalLocation?.artifactLocation?.uri === name
        )
      )
    }

    for (let index = 0; index < CASES.length; index++) {
      it(`${CASES[index].safe ? 'suppresses' : 'reports'} in real engine: ${CASES[index].name}`, () => {
        const count = forFile(`case_${index}.php`).length
        if (CASES[index].safe) assert.strictEqual(count, 0)
        else assert.ok(count >= 1, 'expected at least one source-to-sink finding')
      })
    }
    it('uses built-in fallback without an external rule file', () => {
      assert.strictEqual(summary.ruleConfig, null)
      assert.ok(summary.markedSourceCount > 0)
      assert.ok(summary.matchedSinkCount >= 36)
    })
    it('analyzes standalone PHP function entrypoint parameters', () => {
      assert.strictEqual(forFile('standalone.php').length, 1)
    })
    it('does not cap findings at ten or thirty', () => {
      assert.strictEqual(forFile('uncapped.php').length, 36)
    })
    it('outputs source-to-sink evidence and CWE-98 sink attributes', () => {
      for (const finding of results) {
        assert.ok(finding.sinkInfo.sinkAttribute.includes('CWE-98'))
        assert.ok(finding.codeFlows?.[0]?.threadFlows?.[0]?.locations?.length >= 2)
      }
    })
    it('keeps summary and SARIF finding counts consistent', () => {
      assert.strictEqual(summary.findingCount, results.length)
    })

    function configuredScan(label: string, rule: any, mode = 'BOTH'): any {
      const root = path.join(testRoot, label)
      const sourceDir = path.join(root, 'source')
      const reportDir = path.join(root, 'output')
      fs.mkdirSync(sourceDir, { recursive: true })
      fs.writeFileSync(path.join(sourceDir, 'config.php'), '<?php function custom_render() { include $_GET["page"]; }')
      const ruleFile = typeof rule === 'string' ? rule : path.join(root, 'rules.json')
      if (typeof rule !== 'string') fs.writeFileSync(ruleFile, JSON.stringify(rule))
      const args = [
        sourceDir,
        '--checkerPackIds',
        PACK_ID,
        '--language',
        'php',
        '--report',
        reportDir,
        '--ruleConfigFile',
        ruleFile,
        '--entrypointMode',
        mode,
      ]
      execFileSync(
        process.execPath,
        [
          '-r',
          path.join(ROOT, 'node_modules/tsx/dist/cjs/index.cjs'),
          '-e',
          "require('./src/interface/starter').execute(null, JSON.parse(process.argv[1])).catch(error => { console.error(error); process.exitCode = 1; });",
          JSON.stringify(args),
        ],
        { cwd: ROOT, timeout: 60000, maxBuffer: 8 * 1024 * 1024 }
      )
      return JSON.parse(fs.readFileSync(path.join(reportDir, 'scan_summary.json'), 'utf8'))
    }

    it('loads the shipped external rule file', () => {
      const configured = configuredScan('example-rules', RULE_FILE)
      assert.strictEqual(configured.findingCount, 1)
      assert.deepStrictEqual(configured.ruleConfig, JSON.parse(fs.readFileSync(RULE_FILE, 'utf8')))
    })
    it('honors an explicit empty sink list', () => {
      const configured = configuredScan('disabled-sinks', [
        { checkerIds: [CHECKER_ID], sinks: { FuncCallTaintSink: [] } },
      ])
      assert.strictEqual(configured.findingCount, 0)
    })
    it('does not add default entrypoints in ONLY_CUSTOM mode', () => {
      const configured = configuredScan('custom-empty', RULE_FILE, 'ONLY_CUSTOM')
      assert.strictEqual(configured.entryPointCount, 0)
      assert.strictEqual(configured.findingCount, 0)
    })
    it('honors configured entrypoints and sources in ONLY_CUSTOM mode', () => {
      const [rule] = JSON.parse(fs.readFileSync(RULE_FILE, 'utf8'))
      rule.entrypoints = [{ filePath: 'config.php', functionName: 'custom_render' }]
      rule.sources = { TaintSource: [{ path: '_GET', className: '', scopeFile: 'all', scopeFunc: 'all' }] }
      const configured = configuredScan('custom-source', [rule], 'ONLY_CUSTOM')
      assert.strictEqual(configured.entryPointCount, 1)
      assert.strictEqual(configured.findingCount, 1)
    })
  })
})
