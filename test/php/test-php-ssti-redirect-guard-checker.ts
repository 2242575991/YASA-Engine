import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { before, describe, it } from 'mocha'
import { PHP_SSTI_REDIRECT_SINKS, PhpSstiRedirectGuards } from '../../src/checker/taint/php/php-ssti-redirect-guards'

const { Parser } = require('@ant-yasa/uast-parser-php')
const WORKSPACE = path.resolve(__dirname, '../..')
const CHECKER_ID = 'taint_flow_php_ssti_redirect_guard'
const RULE_CONFIG = path.join(WORKSPACE, 'resource/example-rule-config/rule_config_php_ssti_redirect_guard.json')
const ARTIFACTS = path.join(WORKSPACE, 'logs/pr45-validation-artifacts')
type Case = { name: string; code: string; safe: boolean; index?: number; sites?: number }
type Sink = { name: string; setup: string; emit: string; index?: number; file?: boolean }
const cases: Case[] = []
const templates: Sink[] = [
  { name: 'Twig createTemplate', setup: '$twig = new Twig\\Environment();', emit: '$twig->createTemplate($value);' },
  { name: 'Twig ArrayLoader values', setup: '', emit: "new Twig\\Loader\\ArrayLoader(['index' => $value]);" },
  { name: 'Smarty fetch', setup: '$smarty = new Smarty();', emit: '$smarty->fetch($value);', file: true },
  { name: 'Smarty display', setup: '$smarty = new Smarty();', emit: '$smarty->display($value);', file: true },
  { name: 'Blade render', setup: '', emit: "Illuminate\\Support\\Facades\\Blade::render($value, ['name' => $input]);" },
  { name: 'eval', setup: '', emit: 'eval($value);' },
  { name: 'create_function parameters', setup: '', emit: "create_function($value, 'return 1;');" },
  { name: 'create_function body', setup: '', emit: "create_function('', $value);", index: 1 },
]
const redirects: Sink[] = [
  { name: 'Location header', setup: '', emit: 'header("Location: " . $value);' },
  { name: 'mixed-case Location header', setup: '', emit: 'header("lOcAtIoN: $value");' },
  {
    name: 'Symfony RedirectResponse',
    setup: '',
    emit: 'new Symfony\\Component\\HttpFoundation\\RedirectResponse($value);',
  },
  {
    name: 'Laravel Redirector to',
    setup: '$redirector = new Illuminate\\Routing\\Redirector();',
    emit: '$redirector->to($value);',
  },
  { name: 'Laravel redirect', setup: '', emit: 'redirect($value);' },
  { name: 'Laravel redirect helper chain', setup: '', emit: 'redirect()->to($value);' },
]

function matrix(sinks: Sink[], name: string, code: string, safe: boolean | ((sink: Sink) => boolean) = false): void {
  for (const sink of sinks)
    cases.push({
      name: `${sink.name}: ${name}`,
      code: sink.setup + '\n' + code.replace(/SINK;/g, sink.emit),
      safe: typeof safe === 'function' ? safe(sink) : safe,
      index: sink.index,
    })
}
const template = (name: string, code: string, safe: boolean | ((sink: Sink) => boolean) = false): void =>
  matrix(templates, name, code, safe)
const redirect = (name: string, code: string, safe = false): void => matrix(redirects, name, code, safe)
template('unrestricted template', '$value = $input; SINK;')
template('constant source', "$value = '<p>fixture</p>'; SINK;", true)
template('tainted source concatenation', "$value = '<p>' . $input . '</p>'; SINK;")
template('tainted source interpolation', '$value = "<p>$input</p>"; SINK;')
template('HTML escaping is not a template guard', '$value = htmlspecialchars($input); SINK;')
template('URL encoding is not a template guard', '$value = rawurlencode($input); SINK;')
template(
  'constant template map',
  "$map = ['home' => 'home.tpl', 'about' => 'about.tpl']; $value = $map[$input]; SINK;",
  true
)
template('mutated template map', "$map = ['home' => 'home.tpl']; $map['home'] = $input; $value = $map[$input]; SINK;")
template(
  'strict file allowlist',
  "$value = $input; if (in_array($value, ['home.tpl', 'about.tpl'], true)) { SINK; }",
  (sink) => !!sink.file
)
template('loose file allowlist', "$value = $input; if (in_array($value, ['home.tpl'])) { SINK; }")
template('strict false file allowlist', "$value = $input; if (in_array($value, ['home.tpl'], false)) { SINK; }")
template(
  'dynamic allowlist member',
  "$value = $input; if (in_array($value, ['home.tpl', $_GET['other']], true)) { SINK; }"
)
template(
  'string resource is not a file allowlist',
  "$value = $input; if (in_array($value, ['string:fixture'], true)) { SINK; }"
)
template('late validation', "$value = $input; SINK; if (!in_array($value, ['home.tpl'], true)) return;")
template(
  'validated variable overwritten',
  "$value = $input; if (in_array($value, ['home.tpl'], true)) { $value = $_GET['other']; SINK; }"
)
template('checked a different value', "$value = $input; if (in_array($_GET['other'], ['home.tpl'], true)) { SINK; }")
template(
  'one unguarded disjunction',
  "$value = $input; if (in_array($value, ['home.tpl'], true) || $_GET['other']) { SINK; }"
)
template(
  'strict early rejection',
  "$value = $input; if (!in_array($value, ['home.tpl'], true)) return; SINK;",
  (sink) => !!sink.file
)
template(
  'validation followed by unknown mutation',
  "$value = $input; if (in_array($value, ['home.tpl'], true)) { mutate($value); SINK; }"
)
template(
  'concatenation after allowlist',
  "$value = $input; if (in_array($value, ['home.tpl'], true)) { $value = 'string:' . $value . $_GET['other']; SINK; }"
)

const relative = "preg_match('#^/[a-zA-Z0-9._/-]*$#D', $value) && !str_starts_with($value, '//')"
const parsed = '$parts = parse_url($value); '
const scheme = "in_array($parts['scheme'], ['http', 'https'], true)"
const host = "in_array($parts['host'], ['example.com', 'www.example.com'], true)"
redirect('raw target', '$value = $input; SINK;')
redirect('literal route', "$value = '/home'; SINK;", true)
redirect('weak slash prefix', "$value = $input; if (str_starts_with($value, '/')) { SINK; }")
redirect('weak origin prefix', "$value = $input; if (str_starts_with($value, 'https://example.com')) { SINK; }")
redirect('relative regex alone', "$value = $input; if (preg_match('#^/[a-zA-Z0-9._/-]*$#', $value)) { SINK; }")
redirect(
  'relative regex without protocol rejection',
  "$value = $input; if (preg_match('#^/[a-zA-Z0-9._/-]*$#D', $value)) { SINK; }"
)
redirect(
  'relative regex without final LF rejection',
  "$value = $input; if (preg_match('#^/[a-zA-Z0-9._/-]*$#', $value) && !str_starts_with($value, '//')) { SINK; }"
)
redirect('complete relative proof', `$value = $input; if (${relative}) { SINK; }`, true)
redirect(
  'embedded protocol rejection and absolute end',
  "$value = $input; if (preg_match('#^/(?!/)[A-Za-z0-9._/-]*\\z#', $value)) { SINK; }",
  true
)
redirect(
  'embedded protocol rejection and D modifier',
  "$value = $input; if (preg_match('~^/(?!/)[a-zA-Z0-9._/-]+$~D', $value) === 1) { SINK; }",
  true
)
redirect(
  'explicit LF rejection',
  '$value = $input; if (preg_match("#^/[a-zA-Z0-9._/-]*$#", $value) && !str_starts_with($value, "//") && !str_contains($value, chr(10))) { SINK; }',
  true
)
redirect(
  'missing escaped-string AST cannot establish LF rejection',
  '$value = $input; if (preg_match("#^/[a-zA-Z0-9._/-]*$#", $value) && !str_starts_with($value, "//") && !str_contains($value, "\\n")) { SINK; }'
)
redirect(
  'regex non-false includes no-match',
  "$value = $input; if (preg_match('#^/(?!/)[a-zA-Z0-9._/-]*$#D', $value) !== false) { SINK; }"
)
redirect(
  'broad regex is unproven',
  "$value = $input; if (preg_match('#^/.*$#D', $value) && !str_starts_with($value, '//')) { SINK; }"
)
redirect(
  'relative check on different value',
  `$value = $input; $other = $_GET['other']; if (${relative.replace(/\$value/g, '$other')}) { SINK; }`
)
redirect('relative variable overwritten', `$value = $input; if (${relative}) { $value = $_GET['other']; SINK; }`)
redirect('relative check too late', `$value = $input; SINK; if (!(${relative})) return;`)
redirect('relative early rejection', `$value = $input; if (!(${relative})) return; SINK;`, true)
redirect('nonterminating rejection', `$value = $input; if (!(${relative})) { echo 'invalid'; } SINK;`)
redirect(
  'relative proof on an alias',
  `$value = $input; if (${relative}) { $alias = $value; $value = $alias; SINK; }`,
  true
)
redirect('one unchecked OR branch', `$value = $input; if ((${relative}) || $_GET['other']) { SINK; }`)
redirect(
  'constant route map',
  "$map = ['home' => '/home', 'about' => '/about']; $value = $map[$input] ?? '/'; SINK;",
  true
)
redirect('route map overwritten', "$map = ['home' => '/home']; $map['home'] = $input; $value = $map[$input]; SINK;")
redirect(
  'switch assigns literal routes',
  "$value = $input; switch ($input) { case 'home': $value = '/home'; break; default: $value = '/'; } SINK;",
  true
)
redirect(
  'switch with rejecting default',
  "$value = $input; switch ($input) { case 'home': $value = '/home'; break; default: return; } SINK;",
  true
)
redirect('switch without default', "$value = $input; switch ($input) { case 'home': $value = '/home'; break; } SINK;")
redirect(
  'switch preserves uncontrolled target',
  "$value = $input; switch ($value) { case 'home': break; default: break; } SINK;"
)
redirect(
  'fixed origin encoded parameter',
  "$value = 'https://example.com/search?q=' . rawurlencode($input); SINK;",
  true
)
redirect('fixed origin raw parameter', "$value = 'https://example.com/' . $input; SINK;")
redirect('fixed authority lacks separator', "$value = 'https://example.com' . rawurlencode($input); SINK;")
redirect('dynamic origin', "$value = $input . '/' . rawurlencode($_GET['other']); SINK;")
redirect('encoding later undone', "$value = rawurldecode('https://example.com/' . rawurlencode($input)); SINK;")
redirect(
  'parsed HTTP scheme and strict constant host',
  `$value = $input; ${parsed} if (${scheme} && ${host}) { SINK; }`,
  true
)
redirect('parsed host only', `$value = $input; ${parsed} if (${host}) { SINK; }`)
redirect('parsed scheme only', `$value = $input; ${parsed} if (${scheme}) { SINK; }`)
redirect(
  'loose parsed host allowlist',
  `$value = $input; ${parsed} if (${scheme} && in_array($parts['host'], ['example.com'])) { SINK; }`
)
redirect(
  'strict false parsed host allowlist',
  `$value = $input; ${parsed} if (${scheme} && in_array($parts['host'], ['example.com'], false)) { SINK; }`
)
redirect(
  'nonconstant parsed host allowlist',
  `$value = $input; ${parsed} if (${scheme} && in_array($parts['host'], [$_GET['host']], true)) { SINK; }`
)
redirect(
  'non-HTTP parsed scheme',
  `$value = $input; ${parsed} if (in_array($parts['scheme'], ['ftp'], true) && ${host}) { SINK; }`
)
redirect(
  'parsed weak host prefix',
  `$value = $input; ${parsed} if (${scheme} && str_starts_with($parts['host'], 'example.com')) { SINK; }`
)
redirect(
  'parse a different URL',
  `$value = $input; $parts = parse_url($_GET['other']); if (${scheme} && ${host}) { SINK; }`
)
redirect(
  'parsed URL reassigned',
  `$value = $input; ${parsed} if (${scheme} && ${host}) { $value = $_GET['other']; SINK; }`
)
redirect('parsed URL guard is late', `$value = $input; ${parsed} SINK; if (!(${scheme} && ${host})) return;`)
redirect('parsed URL early rejection', `$value = $input; ${parsed} if (!(${scheme} && ${host})) return; SINK;`, true)
redirect(
  'parse_url component API',
  "$value = $input; $scheme = parse_url($value, PHP_URL_SCHEME); $host = parse_url($value, PHP_URL_HOST); if (in_array($scheme, ['https'], true) && in_array($host, ['example.com'], true)) { SINK; }",
  true
)
redirect('validation interrupted by unknown call', `$value = $input; if (${relative}) { mutate($value); SINK; }`)
redirect(
  'reference write after validation',
  `$value = $input; if (${relative}) { $alias =& $value; $alias = $_GET['other']; SINK; }`
)
redirect(
  'loop cannot retain an external proof',
  `$value = $input; if (${relative}) { while ($_GET['again']) { SINK; $value = $_GET['other']; } }`
)
redirect(
  'exception region cannot retain an external proof',
  `$value = $input; if (${relative}) { try { mutate($value); } catch (Exception $e) {} SINK; }`
)

cases.push(
  {
    name: 'Twig context only',
    code: "$twig = new Twig\\Environment(); $twig->createTemplate('<p>{{ name }}</p>')->render(['name' => $input]);",
    safe: true,
  },
  {
    name: 'Blade context only',
    code: "Illuminate\\Support\\Facades\\Blade::render('<p>{{ $name }}</p>', ['name' => $input]);",
    safe: true,
  },
  {
    name: 'ArrayLoader tainted keys only',
    code: "new Twig\\Loader\\ArrayLoader([$input => '<p>{{ name }}</p>']);",
    safe: true,
  },
  { name: 'Smarty inline source', code: "$s = new Smarty(); $s->fetch('string:' . $input);", safe: false },
  { name: 'Smarty constant inline source', code: "$s = new Smarty(); $s->display('string:fixture');", safe: true },
  {
    name: 'Twig imported alias',
    code: 'use Twig\\Environment as Engine; $twig = new Engine(); $twig->createTemplate($input);',
    safe: false,
  },
  {
    name: 'Blade imported alias',
    code: 'use Illuminate\\Support\\Facades\\Blade as Views; Views::render($input);',
    safe: false,
  },
  {
    name: 'RedirectResponse imported alias',
    code: 'use Symfony\\Component\\HttpFoundation\\RedirectResponse as Response; new Response($input);',
    safe: false,
  },
  { name: 'RedirectResponse short name', code: 'new RedirectResponse($input);', safe: false },
  { name: 'fully qualified function', code: '\\redirect($input);', safe: false },
  { name: 'uppercase function', code: 'HEADER("LOCATION: " . $input);', safe: false },
  { name: 'Content-Type header', code: 'header("Content-Type: " . $input);', safe: true },
  { name: 'custom header', code: 'header("X-Trace: " . $input);', safe: true },
  { name: 'unknown header name', code: 'header($input);', safe: false },
  { name: 'Location value passed via alias', code: '$h = "location: " . $input; header($h);', safe: false },
  {
    name: 'guarded target with aliased header',
    code: `$value = $input; if (${relative}) { $h = 'Location: ' . $value; header($h); }`,
    safe: true,
  },
  {
    name: 'unrelated method names',
    code: '$c = new CustomRenderer(); $c->render($input); $c->to($input); $c->fetch($input);',
    safe: true,
    sites: 0,
  },
  {
    name: 'typed Twig function parameter',
    code: 'function templateFixture(Twig\\Environment $twig, $input) { $twig->createTemplate($input); }',
    safe: false,
  },
  { name: 'function parameter redirect', code: 'function redirectFixture($input) { redirect($input); }', safe: false }
)

function findings(report: any): any[] {
  // The shared emitter omits ruleId; each CLI invocation selects only this checker.
  return report.sarif.runs.flatMap((run: any) => run.results || [])
}
function resultFile(result: any): string {
  const uri = result.locations[0].physicalLocation.artifactLocation.uri
  return path.posix.basename(decodeURIComponent(uri).replace(/\\/g, '/'))
}

describe('PHP SSTI and open redirect guard checker', function () {
  let parser: any
  before(async function () {
    parser = new Parser()
    await parser.init()
  })

  describe('real PHP AST safety and anti-regression matrix', function () {
    for (const testCase of cases)
      it(testCase.name, function () {
        const ast = parser.parse(`<?php\n$input = $_GET['target'];\n${testCase.code}\n`, {
          sourcefile: 'guard-case.php',
        })
        const guards = new PhpSstiRedirectGuards()
        guards.analyze(ast)
        const sites = [...guards.assessments.values()]
        // redirect()->to has a zero-argument helper call and the actual sink.
        const selected = sites.filter((site) => site.node.arguments?.length)
        assert.strictEqual(selected.length, testCase.sites ?? 1, testCase.code)
        for (const site of selected)
          assert.strictEqual(
            site.arguments.find((arg) => arg.index === (testCase.index || 0))?.safe,
            testCase.safe,
            testCase.code
          )
      })
    it('retains all 256 redirect sites', function () {
      const guards = new PhpSstiRedirectGuards()
      guards.analyze(parser.parse('<?php ' + 'redirect($_GET["target"]);\n'.repeat(256)))
      assert.strictEqual(guards.assessments.size, 256)
      assert.ok([...guards.assessments.values()].every((site) => !site.arguments[0].safe))
    })
    it('retains sink order across late validation', function () {
      const guards = new PhpSstiRedirectGuards()
      guards.analyze(
        parser.parse(`<?php $value = $_GET['target']; redirect($value); if (!(${relative})) return; redirect($value);`)
      )
      assert.deepStrictEqual(
        [...guards.assessments.values()].map((site) => site.arguments[0].safe),
        [false, true]
      )
    })
    it('tolerates engine parent pointers', function () {
      const ast = parser.parse('<?php redirect($_GET["target"]);')
      ast.body[0].parent = ast
      ast.body[0].expression.parent = ast.body[0]
      const guards = new PhpSstiRedirectGuards()
      guards.analyze(ast)
      assert.strictEqual(guards.assessments.size, 1)
    })
    it('does not leak imports between files', function () {
      const guards = new PhpSstiRedirectGuards()
      guards.analyze(parser.parse('<?php use Illuminate\\Support\\Facades\\Blade as Views; Views::render($_GET["t"]);'))
      guards.analyze(parser.parse('<?php Views::render($_GET["t"]);'))
      assert.strictEqual(guards.assessments.size, 1)
    })
  })

  describe('opt-in configuration contract', function () {
    it('registers exactly once immediately after the required Go CLI anchor', function () {
      const config = JSON.parse(fs.readFileSync(path.join(WORKSPACE, 'resource/checker/checker-config.json'), 'utf8'))
      const anchor = config.findIndex((item: any) => item.checkerId === 'taint_flow_go_cli_input')
      assert.strictEqual(config[anchor + 1].checkerId, CHECKER_ID)
      assert.strictEqual(config.filter((item: any) => item.checkerId === CHECKER_ID).length, 1)
    })
    it('remains absent from default packs', function () {
      assert.ok(
        !fs.readFileSync(path.join(WORKSPACE, 'resource/checker/checker-pack-config.json'), 'utf8').includes(CHECKER_ID)
      )
    })
    it('uses exactly the same configured and fallback selectors', function () {
      const config = JSON.parse(fs.readFileSync(RULE_CONFIG, 'utf8'))
      assert.deepStrictEqual(config[0].checkerIds, [CHECKER_ID])
      assert.deepStrictEqual(config[0].sinks.FuncCallTaintSink, PHP_SSTI_REDIRECT_SINKS)
      assert.strictEqual(PHP_SSTI_REDIRECT_SINKS.length, 11)
    })
    it('honors an explicitly empty sink list', function () {
      const Rules = require('../../src/checker/common/rules-basic-handler')
      const saved = Rules.getRules
      Rules.getRules = () => [{ checkerIds: [CHECKER_ID], sinks: { FuncCallTaintSink: [] } }]
      try {
        const Checker = require('../../src/checker/taint/php/php-ssti-redirect-guard-checker')
        assert.deepStrictEqual(new Checker({}).checkerRuleConfigContent.sinks.FuncCallTaintSink, [])
      } finally {
        Rules.getRules = saved
      }
    })
  })

  describe('live PhpAnalyzer CLI and SARIF 2.1.0', function () {
    this.timeout(300000)
    const reports = new Map<string, any>()
    let runRoot: string
    before(function () {
      fs.mkdirSync(ARTIFACTS, { recursive: true })
      runRoot = fs.mkdtempSync(path.join(ARTIFACTS, 'cli-'))
      const input = path.join(runRoot, 'input')
      fs.mkdirSync(input)
      cases.forEach((item, index) =>
        fs.writeFileSync(path.join(input, `case_${index}.php`), `<?php\n$input = $_GET['target'];\n${item.code}\n`)
      )
      fs.writeFileSync(
        path.join(input, 'many_sinks.php'),
        '<?php\n$value = $_GET["target"];\n' + 'redirect($value);\n'.repeat(128)
      )
      fs.writeFileSync(
        path.join(input, 'untainted.php'),
        "<?php\nredirect('/home'); eval('return 1;'); header('Content-Type: text/plain');\n"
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
        assert.ok(fs.existsSync(path.join(output, 'report.sarif')), `missing report; see ${runRoot}`)
        reports.set(mode, {
          sarif: JSON.parse(fs.readFileSync(path.join(output, 'report.sarif'), 'utf8')),
          summary: JSON.parse(fs.readFileSync(path.join(output, 'scan_summary.json'), 'utf8')),
        })
      }
      fs.writeFileSync(path.join(ARTIFACTS, 'latest-cli-run.txt'), runRoot + '\n')
    })
    for (const mode of ['fallback', 'example']) {
      it(`${mode}: confirms actual PHP analysis and SARIF version`, function () {
        const report = reports.get(mode)
        assert.strictEqual(report.sarif.version, '2.1.0')
        assert.ok(report.summary.fileCount >= cases.length + 2)
        assert.ok(report.summary.entryPointCount >= cases.length)
        assert.ok(report.summary.markedSourceCount > 0)
        assert.ok(report.summary.matchedSinkCount > 0)
        assert.ok(findings(report).length > 200)
        assert.ok(fs.readFileSync(path.join(runRoot, `${mode}.stdout.log`), 'utf8').includes('PhpAnalyzer'))
      })
      for (const [index, testCase] of cases.entries())
        it(`${mode}: ${testCase.name}`, function () {
          const found = findings(reports.get(mode)).some((result) => resultFile(result) === `case_${index}.php`)
          assert.strictEqual(found, !testCase.safe, testCase.code)
        })
      it(`${mode}: retains all 128 findings in one file`, function () {
        const found = findings(reports.get(mode)).filter((result) => resultFile(result) === 'many_sinks.php')
        assert.strictEqual(found.length, 128)
        assert.strictEqual(
          new Set(found.map((result) => result.locations[0].physicalLocation.region.startLine)).size,
          128
        )
      })
      it(`${mode}: ignores constant inputs and non-Location headers`, function () {
        assert.ok(!findings(reports.get(mode)).some((result) => resultFile(result) === 'untainted.php'))
      })
      it(`${mode}: has precise CWE metadata and source-to-sink locations`, function () {
        const attributes = new Set<string>()
        for (const result of findings(reports.get(mode))) {
          assert.ok(
            result.sinkInfo.sinkAttribute.some((attr: string) => ['CWE-1336', 'CWE-94', 'CWE-601'].includes(attr))
          )
          for (const attr of result.sinkInfo.sinkAttribute) attributes.add(attr)
          assert.ok(result.locations[0].physicalLocation.region.startLine >= 3)
          const flow = result.codeFlows[0].threadFlows[0].locations
          assert.ok(flow.length >= 2)
          assert.ok(flow[0].location.physicalLocation.region.snippet.text.includes('SOURCE:'))
          assert.ok(flow[flow.length - 1].location.physicalLocation.region.snippet.text.includes('SINK:'))
          for (const step of flow) assert.ok(step.location.physicalLocation.artifactLocation.uri)
        }
        assert.deepStrictEqual([...attributes].sort(), ['CWE-1336', 'CWE-601', 'CWE-94'])
      })
    }
    it('fallback and configured rules produce exactly the same semantic SARIF', function () {
      const normalize = (mode: string): string[] =>
        findings(reports.get(mode))
          .map((result) =>
            JSON.stringify(
              {
                message: result.message,
                level: result.level,
                sinkInfo: result.sinkInfo,
                location: result.locations.map((l: any) => l.physicalLocation),
                flow: result.codeFlows.map((f: any) =>
                  f.threadFlows.map((t: any) => t.locations.map((s: any) => s.location.physicalLocation))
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
