import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { before, describe, it } from 'mocha'
import { PHP_PATH_TRAVERSAL_SINKS, PhpPathTraversalGuards } from '../../src/checker/taint/php/php-path-traversal-guards'

const { Parser } = require('@ant-yasa/uast-parser-php')
const WORKSPACE = path.resolve(__dirname, '../..')
const CHECKER_ID = 'taint_flow_php_path_traversal_guard'
const RULE_CONFIG = path.join(WORKSPACE, 'resource/example-rule-config/rule_config_php_path_traversal_guard.json')
const ARTIFACTS = path.join(WORKSPACE, 'logs/pr42-validation-artifacts')

type Case = { name: string; code: string; safe: boolean; index?: number; kinds?: string[]; integration?: boolean }
type Sink = { name: string; index: number; emit: string }
const sinks: Sink[] = [
  { name: 'file_get_contents', index: 0, emit: 'file_get_contents($path);' },
  { name: 'file_put_contents path', index: 0, emit: "file_put_contents($path, 'fixture data');" },
  { name: 'fopen path', index: 0, emit: "fopen($path, 'r');" },
  { name: 'readfile', index: 0, emit: 'readfile($path);' },
  { name: 'unlink', index: 0, emit: 'unlink($path);' },
  { name: 'file', index: 0, emit: 'file($path);' },
  { name: 'copy source', index: 0, emit: "copy($path, '/var/app/fixed.txt');" },
  { name: 'copy destination', index: 1, emit: "copy('/var/app/fixed.txt', $path);" },
  { name: 'rename source', index: 0, emit: "rename($path, '/var/app/fixed.txt');" },
  { name: 'rename destination', index: 1, emit: "rename('/var/app/fixed.txt', $path);" },
  { name: 'move_uploaded_file source', index: 0, emit: "move_uploaded_file($path, '/var/app/fixed.txt');" },
  { name: 'move_uploaded_file destination', index: 1, emit: "move_uploaded_file('/var/app/fixed.txt', $path);" },
  { name: 'SplFileObject constructor', index: 0, emit: 'new SplFileObject($path);' },
  { name: 'ZipArchive extraction destination', index: 0, emit: '$zip = new ZipArchive(); $zip->extractTo($path);' },
]

const scenarios: Case[] = []
const scenario = (name: string, code: string, safe = false, integration = true): void => {
  scenarios.push({ name, code, safe, integration })
}
scenario('unrestricted input', '$path = $input; SINK;')
scenario('constant path', "$path = '/var/app/uploads/a.txt'; SINK;", true)
scenario('integer cast under a fixed directory', "$path = '/var/app/uploads/' . (int)$input; SINK;", true)
scenario('intval under a fixed directory', "$path = '/var/app/uploads/' . intval($input); SINK;", true)
scenario('basename alone', '$path = basename($input); SINK;')
scenario(
  'basename with directory but without filename validation',
  "$name = basename($input); $path = '/var/app/uploads/' . $name; SINK;"
)
scenario(
  'basename concatenation without a separator',
  "$name = basename($input); $path = '/var/app/uploads' . $name; SINK;"
)
scenario(
  'dot-permitting regex without dot rejection',
  "$name = basename($input); if (preg_match('/^[a-zA-Z0-9._-]+$/', $name)) { $path = '/var/app/uploads/' . $name; SINK; }"
)
scenario(
  'regex rejects only single dot',
  "$name = basename($input); if ($name !== '.' && preg_match('/^[a-zA-Z0-9._-]+$/', $name)) { $path = '/var/app/uploads/' . $name; SINK; }"
)
scenario(
  'basename and strict filename grammar with both dot names rejected',
  "$name = basename($input); if ($name !== '.' && $name !== '..' && preg_match('/^[a-zA-Z0-9._-]+$/', $name)) { $path = '/var/app/uploads/' . $name; SINK; }",
  true
)
scenario(
  'filename grammar without dots',
  "$name = basename($input); if (preg_match('/^[A-Za-z0-9_-]+$/D', $name) === 1) { $path = '/var/app/uploads/' . $name; SINK; }",
  true
)
scenario(
  'strict constant in_array allowlist',
  "$name = basename($input); if (in_array($name, ['a.txt', 'b.txt'], true)) { $path = '/var/app/uploads/' . $name; SINK; }",
  true
)
scenario(
  'loose in_array allowlist',
  "$name = basename($input); if (in_array($name, ['a.txt', 'b.txt'])) { $path = '/var/app/uploads/' . $name; SINK; }"
)
scenario(
  'in_array explicitly disables strict comparison',
  "$name = basename($input); if (in_array($name, ['a.txt', 'b.txt'], false)) { $path = '/var/app/uploads/' . $name; SINK; }"
)
scenario(
  'allowlist contains an untrusted element',
  "$name = basename($input); if (in_array($name, ['a.txt', $input], true)) { $path = '/var/app/uploads/' . $name; SINK; }"
)
scenario(
  'constant array key allowlist',
  "const ALLOWED = ['a.txt' => true, 'b.txt' => true]; $name = basename($input); if (isset(ALLOWED[$name])) { $path = '/var/app/uploads/' . $name; SINK; }",
  true
)
scenario(
  'string switch allowlist with terminating default',
  "$name = basename($input); switch ($name) { case 'a.txt': case 'b.txt': break; default: return; } $path = '/var/app/uploads/' . $name; SINK;",
  true
)
scenario(
  'switch default does not terminate',
  "$name = basename($input); switch ($name) { case 'a.txt': break; default: break; } $path = '/var/app/uploads/' . $name; SINK;"
)
const canonical = "$base = realpath('/var/app/uploads'); $real = realpath($input); "
scenario(
  'canonical paths and separator boundary',
  canonical +
    'if ($base !== false && $real !== false && str_starts_with($real, $base . DIRECTORY_SEPARATOR)) { $path = $real; SINK; }',
  true
)
scenario(
  'canonical strpos with strict zero comparison',
  canonical + "if ($base !== false && $real !== false && strpos($real, $base . '/') === 0) { $path = $real; SINK; }",
  true
)
scenario(
  'target realpath failure not rejected',
  canonical + "if ($base !== false && str_starts_with($real, $base . '/')) { $path = $real; SINK; }"
)
scenario(
  'base realpath failure not rejected',
  canonical + "if ($real !== false && str_starts_with($real, $base . '/')) { $path = $real; SINK; }"
)
scenario(
  'sibling prefix without separator boundary',
  canonical + 'if ($base !== false && $real !== false && str_starts_with($real, $base)) { $path = $real; SINK; }'
)
scenario(
  'checking normalized path then using original input',
  canonical + "if ($base !== false && $real !== false && str_starts_with($real, $base . '/')) { $path = $input; SINK; }"
)
scenario(
  'checked variable reassigned',
  "$name = basename($input); if (in_array($name, ['a.txt'], true)) { $name = $input; $path = '/var/app/uploads/' . $name; SINK; }"
)
scenario(
  'late allowlist check',
  "$name = basename($input); $path = '/var/app/uploads/' . $name; SINK; if (!in_array($name, ['a.txt'], true)) return;"
)
scenario(
  'nonterminating rejection branch',
  "$name = basename($input); if (!in_array($name, ['a.txt'], true)) { echo 'rejected'; } $path = '/var/app/uploads/' . $name; SINK;"
)
scenario(
  'strict allowlist early return',
  "$name = basename($input); if (!in_array($name, ['a.txt', 'b.txt'], true)) return; $path = '/var/app/uploads/' . $name; SINK;",
  true
)
scenario(
  'regex and dot early rejection',
  "$name = basename($input); if (!preg_match('/^[a-zA-Z0-9._-]+$/', $name) || $name === '.' || $name === '..') return; $path = '/var/app/uploads/' . $name; SINK;",
  true
)
scenario('raw dot substring check', "if (strpos($input, '..') === false) { $path = $input; SINK; }")
scenario('substring replacement is not confinement', "$path = str_replace('../', '', $input); SINK;")
scenario(
  'checking a different variable',
  "$name = basename($input); $other = basename($_GET['other']); if (in_array($other, ['a.txt'], true)) { $path = '/var/app/uploads/' . $name; SINK; }"
)
scenario(
  'validated scalar alias',
  "$name = basename($input); if (in_array($name, ['a.txt'], true)) { $alias = $name; $path = '/var/app/uploads/' . $alias; SINK; }",
  true
)
scenario(
  'one unvalidated OR branch',
  "$name = basename($input); if (in_array($name, ['a.txt'], true) || $_GET['mode']) { $path = '/var/app/uploads/' . $name; SINK; }"
)
scenario(
  'preg_match non-false includes zero matches',
  "$name = basename($input); if (preg_match('/^[A-Za-z0-9_-]+$/', $name) !== false) { $path = '/var/app/uploads/' . $name; SINK; }"
)
scenario(
  'normalization result overwritten',
  canonical +
    "if ($base !== false && $real !== false && str_starts_with($real, $base . '/')) { $real = $input; $path = $real; SINK; }"
)
scenario(
  'base overwritten before prefix comparison',
  canonical + "$base = $input; if ($real !== false && str_starts_with($real, $base . '/')) { $path = $real; SINK; }"
)
scenario(
  'integer component followed by untrusted text',
  "$path = '/var/app/uploads/' . intval($input) . $_GET['suffix']; SINK;"
)
scenario(
  'constant array value selection',
  "$paths = ['a' => '/var/app/uploads/a.txt', 'b' => '/var/app/uploads/b.txt']; $path = $paths[$input]; SINK;",
  true
)
scenario(
  'multiline regex is not a filename proof',
  "$name = basename($input); if (preg_match('/^[A-Za-z0-9_-]+$/m', $name)) { $path = '/var/app/uploads/' . $name; SINK; }"
)
scenario(
  'strict equality allowlist',
  "$name = basename($input); if ($name === 'a.txt') { $path = '/var/app/uploads/' . $name; SINK; }",
  true
)
scenario(
  'allowlist of dot directory names',
  "$name = basename($input); if (in_array($name, ['.', '..'], true)) { $path = '/var/app/uploads/' . $name; SINK; }"
)

const cases: Case[] = scenarios.flatMap((item) =>
  sinks.map((sink) => ({
    ...item,
    name: `${sink.name}: ${item.name}`,
    code: item.code.replace('SINK;', sink.emit),
    index: sink.index,
  }))
)
const add = (name: string, code: string, safe = false, extra: Partial<Case> = {}): void => {
  cases.push({ name, code, safe, integration: true, ...extra })
}

for (const termination of ['return', 'exit', 'die', "throw new RuntimeException('invalid name')"]) {
  add(
    `early rejection via ${termination}`,
    `$name = basename($input); if (!in_array($name, ['a.txt'], true)) { ${termination}; } readfile('/var/app/uploads/' . $name);`,
    true
  )
}
for (const predicate of ['str_starts_with', 'strpos']) {
  for (const targetChecked of [false, true])
    for (const baseChecked of [false, true])
      for (const boundary of [false, true]) {
        const prefix = boundary ? "$base . '/'" : '$base'
        const check = predicate === 'strpos' ? `strpos($real, ${prefix}) === 0` : `str_starts_with($real, ${prefix})`
        add(
          `${predicate} proof matrix target=${targetChecked} base=${baseChecked} separator=${boundary}`,
          canonical +
            `if (${baseChecked ? '$base !== false && ' : ''}${targetChecked ? '$real !== false && ' : ''}${check}) readfile($real);`,
          targetChecked && baseChecked && boundary
        )
      }
}
add(
  'negative canonical guard dominates sink',
  canonical +
    "if ($base === false || $real === false || !str_starts_with($real, $base . '/')) return; readfile($real);",
  true
)
add(
  'reversed strict false and zero comparisons',
  canonical + "if (false !== $base && false !== $real && 0 === strpos($real, $base . '/')) readfile($real);",
  true
)
add(
  'prefix test before failure tests in conjunction',
  canonical + "if (str_starts_with($real, $base . '/') && $real !== false && $base !== false) readfile($real);",
  true
)
add(
  'strpos non-false is not a prefix proof',
  canonical + "if ($base !== false && $real !== false && strpos($real, $base . '/') !== false) readfile($real);"
)
add(
  'dynamic canonical base',
  "$base = realpath($_GET['base']); $real = realpath($input); if ($base !== false && $real !== false && str_starts_with($real, $base . '/')) readfile($real);"
)
add(
  'unknown call invalidates checked values',
  "$name = basename($input); if (!in_array($name, ['a.txt'], true)) return; mutate($name); readfile('/var/app/uploads/' . $name);"
)
add(
  'reference alias invalidates checked values',
  "$name = basename($input); if (!in_array($name, ['a.txt'], true)) return; $alias =& $name; $alias = $input; readfile('/var/app/uploads/' . $name);"
)
add(
  'ordinary scalar alias survives independent reassignment',
  "$name = basename($input); if (!in_array($name, ['a.txt'], true)) return; $alias = $name; $name = $input; readfile('/var/app/uploads/' . $alias);",
  true
)
add(
  'compound reassignment invalidates checked values',
  "$name = basename($input); if (!in_array($name, ['a.txt'], true)) return; $name .= $input; readfile('/var/app/uploads/' . $name);"
)
add(
  'both branches assign a constant path',
  "if ($_GET['mode']) { $path = '/var/app/a.txt'; } else { $path = '/var/app/b.txt'; } readfile($path);",
  true
)
add(
  'one branch assigns an untrusted path',
  "if ($_GET['mode']) { $path = '/var/app/a.txt'; } else { $path = $input; } readfile($path);"
)
add(
  'validation on one branch does not dominate',
  "$name = basename($input); if ($_GET['mode']) { if (!in_array($name, ['a.txt'], true)) return; } readfile('/var/app/uploads/' . $name);"
)
add(
  'loop reentry discards inherited validation',
  "$name = basename($input); if (!in_array($name, ['a.txt'], true)) return; while ($_GET['mode']) { readfile('/var/app/uploads/' . $name); $name = $input; }"
)
add(
  'validation after loop does not guard its body',
  "$name = basename($input); while ($_GET['mode']) { readfile('/var/app/uploads/' . $name); } if (!in_array($name, ['a.txt'], true)) return;"
)
add(
  'loop break is not function termination',
  "$name = basename($input); while ($_GET['mode']) { if (!in_array($name, ['a.txt'], true)) break; } readfile('/var/app/uploads/' . $name);"
)
add(
  'loose switch on unknown type is not a proof',
  "switch ($input) { case 'a.txt': break; default: return; } readfile('/var/app/uploads/' . $input);"
)
add(
  'constant key allowlist mutated before lookup',
  "$allowed = ['a.txt' => true]; $allowed[$input] = true; if (isset($allowed[$input])) readfile('/var/app/uploads/' . $input);"
)
add(
  'constant key lookup validates a different input',
  "const ALLOWED = ['a.txt' => true]; if (isset(ALLOWED[$input])) readfile($_GET['other']);"
)
add(
  'strict filename grammar with end-of-subject anchor',
  "$name = basename($input); if (preg_match('~^[a-zA-Z0-9._-]+\\z~', $name) && $name !== '.' && $name !== '..') readfile('/var/app/uploads/' . $name);",
  true
)
add(
  'filename grammar still needs a fixed directory',
  "$name = basename($input); if (preg_match('/^[a-zA-Z0-9._-]+$/', $name) && $name !== '.' && $name !== '..') readfile($name);"
)
add(
  'unknown prefix is not a fixed directory',
  "$name = basename($input); if (preg_match('/^[A-Za-z0-9_-]+$/', $name)) readfile($_GET['directory'] . '/' . $name);"
)
add(
  'stream-capable fixed prefix is not confinement',
  "$name = basename($input); if (preg_match('/^[A-Za-z0-9_-]+$/', $name)) readfile('custom://' . $name);"
)
add(
  'archive input remains untrusted with a constant extraction directory',
  "$zip = new ZipArchive(); $zip->open($input); $zip->extractTo('/var/app/uploads');",
  false,
  { kinds: ['archive'] }
)
add(
  'archive input is not made trustworthy by numeric conversion of its filename',
  "$zip = new ZipArchive(); $zip->open('/var/app/' . intval($input)); $zip->extractTo('/var/app/uploads');",
  false,
  { kinds: ['archive'] }
)
add(
  'constant archive and constant destination',
  "$zip = new ZipArchive(); $zip->open('/var/app/trusted.zip'); $zip->extractTo('/var/app/uploads');",
  true
)
add(
  'archive alias retains input provenance',
  "$zip = new ZipArchive(); $alias = $zip; $alias->open($input); $zip->extractTo('/var/app/uploads');",
  false,
  { kinds: ['archive'] }
)
add(
  'independent archive objects do not share provenance',
  "$zip = new ZipArchive(); $other = new ZipArchive(); $zip->open($input); $other->open('/var/app/trusted.zip'); $other->extractTo('/var/app/uploads');",
  true
)
add('tainted write data is not a path', "file_put_contents('/var/app/a.txt', $input);", true)
add('tainted fopen mode is not a path', "fopen('/var/app/a.txt', $input);", true)
add('numeric direct argument cannot contain traversal syntax', 'readfile((int)$input);', true)
add('fully qualified builtin', '\\FILE_GET_CONTENTS($input);')
add('fully qualified constructor', 'new \\SplFileObject($input);')
add(
  'guarded function parameter',
  "function confinedName($input) { $name = basename($input); if (!in_array($name, ['a.txt'], true)) return; readfile('/var/app/uploads/' . $name); }",
  true
)
add('tainted function parameter reaches sink', 'function unconfinedName($input) { readfile($input); }')
add(
  'constant allowlist remains visible in function scope',
  "const ALLOWED = ['a.txt' => true]; function confinedKey($input) { if (!isset(ALLOWED[$input])) return; readfile('/var/app/uploads/' . $input); }",
  true
)

add('compound assignment preserves new input provenance', "$path = '/var/app/'; $path .= $input; readfile($path);")
add(
  'catch cannot inherit a successful try-body check',
  "$name = basename($input); try { if (!in_array($name, ['a.txt'], true)) throw new RuntimeException(); } catch (Exception $e) { readfile('/var/app/' . $name); }"
)
add(
  'catch sees input introduced before an exception',
  "$path = '/var/app/a.txt'; try { $path = $input; throw new RuntimeException(); } catch (Exception $e) { readfile($path); }"
)
add('finally executes even after a try-body return', 'try { return; } finally { readfile($input); }')

function findings(report: any): any[] {
  return report.sarif.runs.flatMap((run: any) => run.results || [])
}
function resultFile(result: any): string {
  return decodeURIComponent(result.locations[0].physicalLocation.artifactLocation.uri)
    .replace(/\\/g, '/')
    .split('/')
    .pop()!
}

describe('PHP path traversal guard checker', function () {
  let parser: any
  before(async function () {
    parser = new Parser()
    await parser.init()
  })

  describe('real PHP parser guard matrix', function () {
    for (const testCase of cases) {
      it(testCase.name, function () {
        const ast = parser.parse(`<?php\n$input = $_GET['path'];\n${testCase.code}\n`, { sourcefile: 'guard-case.php' })
        const guards = new PhpPathTraversalGuards()
        guards.analyze(ast)
        const sites = [...guards.assessments.values()]
        assert.strictEqual(sites.length, 1, 'expected exactly one supported sink')
        const args = sites[0].arguments.filter((arg) =>
          testCase.kinds
            ? testCase.kinds.includes(arg.kind)
            : arg.kind === 'path' && arg.index === (testCase.index || 0)
        )
        assert.ok(args.length > 0, 'expected path selector coverage')
        for (const arg of args) assert.strictEqual(arg.safe, testCase.safe, testCase.code)
      })
    }

    it('retains every sink beyond 200 sites', function () {
      const guards = new PhpPathTraversalGuards()
      guards.analyze(parser.parse(`<?php ${'readfile($_GET["path"]);\n'.repeat(256)}`))
      assert.strictEqual(guards.assessments.size, 256)
      assert.ok([...guards.assessments.values()].every((site) => !site.arguments[0].safe))
    })

    it('keeps safety local to sink order', function () {
      const guards = new PhpPathTraversalGuards()
      guards.analyze(
        parser.parse(
          "<?php $name = basename($_GET['path']); readfile('/var/app/' . $name); if (!in_array($name, ['a.txt'], true)) return; readfile('/var/app/' . $name);"
        )
      )
      assert.deepStrictEqual(
        [...guards.assessments.values()].map((site) => site.arguments[0].safe),
        [false, true]
      )
    })

    it('checks both copy paths independently', function () {
      const guards = new PhpPathTraversalGuards()
      guards.analyze(parser.parse("<?php copy('/var/app/a.txt', $_GET['destination']);"))
      assert.deepStrictEqual(
        [...guards.assessments.values()][0].arguments.map((arg) => [arg.index, arg.safe]),
        [
          [0, true],
          [1, false],
        ]
      )
    })

    it('ignores methods with unrelated receiver classes', function () {
      const guards = new PhpPathTraversalGuards()
      guards.analyze(
        parser.parse(
          "<?php $reader = new CustomReader(); $reader->extractTo($_GET['path']); new CustomFile($_GET['path']);"
        )
      )
      assert.strictEqual(guards.assessments.size, 0)
    })

    it('tolerates parent links added by the engine', function () {
      const ast = parser.parse('<?php readfile($_GET["path"]);')
      ast.body[0].parent = ast
      ast.body[0].expression.parent = ast.body[0]
      const guards = new PhpPathTraversalGuards()
      guards.analyze(ast)
      assert.strictEqual(guards.assessments.size, 1)
    })
  })

  describe('opt-in configuration', function () {
    it('registers immediately after callchain_js', function () {
      const config = JSON.parse(fs.readFileSync(path.join(WORKSPACE, 'resource/checker/checker-config.json'), 'utf8'))
      const anchor = config.findIndex((item: any) => item.checkerId === 'callchain_js')
      assert.strictEqual(config[anchor + 1].checkerId, CHECKER_ID)
      assert.strictEqual(config.filter((item: any) => item.checkerId === CHECKER_ID).length, 1)
    })
    it('does not opt any default checker pack into the checker', function () {
      assert.ok(
        !fs.readFileSync(path.join(WORKSPACE, 'resource/checker/checker-pack-config.json'), 'utf8').includes(CHECKER_ID)
      )
    })
    it('keeps fallback selectors identical to example selectors', function () {
      const rules = JSON.parse(fs.readFileSync(RULE_CONFIG, 'utf8'))
      assert.deepStrictEqual(rules[0].checkerIds, [CHECKER_ID])
      assert.deepStrictEqual(rules[0].sinks.FuncCallTaintSink, PHP_PATH_TRAVERSAL_SINKS)
      assert.strictEqual(PHP_PATH_TRAVERSAL_SINKS.length, 11)
    })
    it('honors an explicitly empty sink configuration', function () {
      const Rules = require('../../src/checker/common/rules-basic-handler')
      const saved = Rules.getRules
      Rules.getRules = () => [{ checkerIds: [CHECKER_ID], sinks: { FuncCallTaintSink: [] } }]
      try {
        const Checker = require('../../src/checker/taint/php/php-path-traversal-guard-checker')
        const checker = new Checker({})
        assert.deepStrictEqual(checker.checkerRuleConfigContent.sinks.FuncCallTaintSink, [])
      } finally {
        Rules.getRules = saved
      }
    })
  })

  describe('real PhpAnalyzer CLI and SARIF 2.1.0', function () {
    this.timeout(300000)
    const reports = new Map<string, any>()
    const integration = cases.filter((item) => item.integration)
    let runRoot: string

    before(function () {
      fs.mkdirSync(ARTIFACTS, { recursive: true })
      runRoot = fs.mkdtempSync(path.join(ARTIFACTS, 'cli-'))
      const input = path.join(runRoot, 'input')
      fs.mkdirSync(input)
      integration.forEach((item, index) =>
        fs.writeFileSync(path.join(input, `case_${index}.php`), `<?php\n$input = $_GET['path'];\n${item.code}\n`)
      )
      fs.writeFileSync(
        path.join(input, 'many_sinks.php'),
        `<?php\n$path = $_GET['path'];\n${'readfile($path);\n'.repeat(128)}`
      )
      fs.writeFileSync(
        path.join(input, 'untainted.php'),
        "<?php readfile('/var/app/a.txt'); file_put_contents('/var/app/b.txt', 'fixture');"
      )
      for (const mode of ['fallback', 'example']) {
        const output = path.join(runRoot, mode)
        const args = [
          '--require',
          'tsx/cjs',
          path.join(WORKSPACE, 'src/main.ts'),
          input,
          '--analyzer',
          'PhpAnalyzer',
          '--checkerIds',
          CHECKER_ID,
          '--report',
          output,
          '--workerCount',
          '1',
        ]
        if (mode === 'example') args.push('--ruleConfigFile', RULE_CONFIG)
        const result = spawnSync(process.execPath, args, {
          cwd: WORKSPACE,
          encoding: 'utf8',
          timeout: 240000,
          maxBuffer: 32 * 1024 * 1024,
        })
        fs.writeFileSync(path.join(runRoot, `${mode}.stdout.log`), result.stdout || '')
        fs.writeFileSync(path.join(runRoot, `${mode}.stderr.log`), result.stderr || '')
        assert.ifError(result.error)
        assert.strictEqual(result.status, 0, `${mode}: ${result.stdout}\n${result.stderr}`)
        const sarifPath = path.join(output, 'report.sarif')
        assert.ok(fs.existsSync(sarifPath), `${mode}: missing SARIF; see ${runRoot}`)
        reports.set(mode, {
          sarif: JSON.parse(fs.readFileSync(sarifPath, 'utf8')),
          summary: JSON.parse(fs.readFileSync(path.join(output, 'scan_summary.json'), 'utf8')),
        })
      }
      fs.writeFileSync(path.join(ARTIFACTS, 'latest-cli-run.txt'), runRoot + '\n')
    })

    for (const mode of ['fallback', 'example']) {
      it(`${mode}: confirms the real analyzer, sources, files and findings`, function () {
        const report = reports.get(mode)
        assert.strictEqual(report.sarif.version, '2.1.0')
        assert.ok(report.summary.fileCount >= integration.length + 2)
        assert.ok(report.summary.entryPointCount >= integration.length)
        assert.ok(report.summary.markedSourceCount > 0)
        assert.ok(report.summary.matchedSinkCount > 0)
        assert.ok(findings(report).length > 100)
        const log = fs.readFileSync(path.join(runRoot, `${mode}.stdout.log`), 'utf8')
        assert.ok(log.includes('PhpAnalyzer'))
      })
      for (const [index, testCase] of integration.entries()) {
        it(`${mode}: ${testCase.name}`, function () {
          const found = findings(reports.get(mode)).some((result) => resultFile(result) === `case_${index}.php`)
          assert.strictEqual(found, !testCase.safe, testCase.code)
        })
      }
      it(`${mode}: retains all 128 findings in one file`, function () {
        const found = findings(reports.get(mode)).filter((result) => resultFile(result) === 'many_sinks.php')
        assert.strictEqual(found.length, 128)
        assert.strictEqual(
          new Set(found.map((result) => result.locations[0].physicalLocation.region.startLine)).size,
          128
        )
      })
      it(`${mode}: does not report constant input`, function () {
        assert.ok(!findings(reports.get(mode)).some((result) => resultFile(result) === 'untainted.php'))
      })
      it(`${mode}: carries CWE-22 and actual source/sink locations`, function () {
        for (const result of findings(reports.get(mode))) {
          assert.ok(result.message.text.includes('CWE-22'))
          assert.ok(result.sinkInfo.sinkAttribute.includes('CWE-22'))
          assert.ok(result.locations[0].physicalLocation.region.startLine >= 3)
          const flow = result.codeFlows[0].threadFlows[0].locations
          assert.ok(flow.length >= 2)
          assert.ok(flow[0].location.physicalLocation.region.snippet.text.includes('SOURCE:'))
          assert.ok(flow[flow.length - 1].location.physicalLocation.region.snippet.text.includes('SINK:'))
          for (const step of flow) assert.ok(step.location.physicalLocation.artifactLocation.uri)
        }
      })
    }

    it('fallback and example packs produce identical semantic SARIF findings', function () {
      const normalize = (mode: string): string[] =>
        findings(reports.get(mode))
          .map((result) =>
            JSON.stringify(
              {
                message: result.message,
                level: result.level,
                sinkInfo: result.sinkInfo,
                location: result.locations.map((location: any) => location.physicalLocation),
                flow: result.codeFlows.map((flow: any) =>
                  flow.threadFlows.map((thread: any) =>
                    thread.locations.map((step: any) => step.location.physicalLocation)
                  )
                ),
              },
              (key, value) => (['nodeHash', 'nodehash'].includes(key) ? undefined : value)
            )
          )
          .sort()
      assert.deepStrictEqual(normalize('fallback'), normalize('example'))
    })
  })
})
