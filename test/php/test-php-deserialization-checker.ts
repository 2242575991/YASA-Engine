import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { after, before, describe, it } from 'mocha'

const Config = require('../../src/config')
const PhpAnalyzer = require('../../src/engine/analyzer/php/common/php-analyzer')

const ROOT = path.resolve(__dirname, '../..')
const CHECKER = 'taint_flow_php_unsafe_deserialization'
const PACK = 'taint-flow-php-unsafe-deserialization'
const RULES = path.join(ROOT, 'resource/example-rule-config/rule_config_php_deserialization.json')

describe('PHP unsafe deserialization checker (CWE-502)', function () {
  this.timeout(60000)
  let directory: string
  let counter = 0
  const originalConfig = { ...Config }

  before(function () {
    directory = fs.mkdtempSync(path.join(ROOT, '.php-deserialization-test-'))
  })

  after(function () {
    for (const key of Object.keys(Config)) if (!(key in originalConfig)) delete Config[key]
    Object.assign(Config, originalConfig)
    const resolved = path.resolve(directory)
    assert.strictEqual(path.dirname(resolved), ROOT)
    assert.ok(path.basename(resolved).startsWith('.php-deserialization-test-'))
    fs.rmSync(resolved, { recursive: true, force: true })
  })

  async function scan(body: string, pack = false): Promise<any[]> {
    const file = path.join(directory, `case-${++counter}.php`)
    const code = `<?php\n${body}\n`
    fs.writeFileSync(file, code)
    Object.assign(Config, {
      dumpCG: false,
      dumpAllCG: false,
      dumpAST: false,
      dumpAllAST: false,
      language: 'php',
      analyzer: 'php',
      single: true,
      checkerIds: pack ? [] : [CHECKER],
      checkerPackIds: pack ? [PACK] : [],
      ruleConfigFile: RULES,
      entryPointMode: 'BOTH',
      maindir: directory,
      maindirPrefix: directory + path.sep,
      reportDir: path.join(directory, 'report'),
      taintTraceOutputStrategy: 'callstack-only',
    })
    const analyzer = new PhpAnalyzer({ ...Config, mode: { intra: true }, sanity: true })
    const result = await analyzer.analyzeSingleFile(code, file)
    assert.ok(result, 'PHP analysis must complete successfully')
    return Object.values(analyzer.getCheckerManager().resultManager.getFindings()).flat() as any[]
  }

  function vulnerable(name: string, code: string): void {
    it(name, async function () {
      const findings = await scan(code)
      assert.ok(findings.length >= 1, 'Expected a CWE-502 finding')
      for (const finding of findings) {
        assert.strictEqual(finding.type, CHECKER)
        assert.strictEqual(finding.cwe, 'CWE-502')
        assert.strictEqual(finding.trace[0].tag, 'SOURCE: ')
        assert.strictEqual(finding.trace[finding.trace.length - 1].tag, 'SINK: ')
      }
    })
  }

  function safe(name: string, code: string): void {
    it(name, async function () {
      assert.strictEqual((await scan(code)).length, 0, 'Safe control must produce zero findings')
    })
  }

  for (const source of ['_GET', '_POST', '_COOKIE', '_REQUEST']) {
    vulnerable(`reports unserialize from $${source}`, `unserialize($${source}['data']);`)
  }
  vulnerable('reports a function parameter', 'function decode($data) { return unserialize($data); }')
  vulnerable(
    'reports a class method parameter',
    'class Loader { public function decode($data) { return unserialize($data); } }'
  )
  vulnerable(
    'propagates through an assigned request value',
    "$data = $_GET['data']; $copy = $data; unserialize($copy);"
  )
  vulnerable(
    'reports a call through a PHP helper',
    "function decode($data) { unserialize($data); } decode($_GET['data']);"
  )
  vulnerable('recognizes case insensitive global builtins', "\\UnSeRiAlIzE($_POST['data']);")
  safe('ignores a fixed serialized scalar', "unserialize('i:42;');")
  safe(
    'ignores a parameter overwritten with a constant',
    "function decode($data) { $data = 'i:42;'; unserialize($data); }"
  )

  safe('suppresses short array allowed_classes false', "unserialize($_GET['data'], ['allowed_classes' => false]);")
  safe('suppresses long array allowed_classes false', "unserialize($_GET['data'], array('allowed_classes' => false));")
  safe(
    'suppresses local short array options',
    "$opts = ['allowed_classes' => false]; unserialize($_POST['data'], $opts);"
  )
  safe(
    'suppresses local long array options',
    "$opts = array('allowed_classes' => false); unserialize($_GET['data'], $opts);"
  )
  safe(
    'suppresses constant options',
    "const OPTIONS = ['allowed_classes' => false]; unserialize($_GET['data'], OPTIONS);"
  )
  safe(
    'suppresses defined constant options',
    "define('OPTIONS', ['allowed_classes' => false]); unserialize($_GET['data'], OPTIONS);"
  )
  safe(
    'suppresses class constant options',
    "class Loader { const OPTIONS = ['allowed_classes' => false]; public function decode($data) { unserialize($data, self::OPTIONS); } }"
  )
  safe(
    'preserves safe options copied before another variable changes',
    "$opts = ['allowed_classes' => false]; $copy = $opts; $opts = $_GET['options']; unserialize($_GET['data'], $copy);"
  )
  safe(
    'accepts both branches disabling classes',
    "$opts = $_GET['flag'] ? ['allowed_classes' => false] : array('allowed_classes' => false); unserialize($_GET['data'], $opts);"
  )
  safe(
    'retains safe options across an unchanged simple reference',
    "$opts = ['allowed_classes' => false]; $alias =& $opts; unserialize($_GET['data'], $alias);"
  )
  vulnerable('reports allowed_classes true', "unserialize($_GET['data'], ['allowed_classes' => true]);")
  vulnerable(
    'reports nonempty allowed class arrays',
    "unserialize($_GET['data'], ['allowed_classes' => [Foo::class]]);"
  )
  vulnerable('reports dynamic options', "unserialize($_GET['data'], $_POST['options']);")
  vulnerable(
    'reports unknown function parameter options',
    'function decode($data, $opts) { unserialize($data, $opts); }'
  )
  vulnerable(
    'reports allowed_classes with a dynamic value',
    "unserialize($_GET['data'], ['allowed_classes' => $_POST['classes']]);"
  )
  vulnerable(
    'does not treat the string false as boolean false',
    "unserialize($_GET['data'], ['allowed_classes' => 'false']);"
  )
  vulnerable(
    'reports options reassigned after safe initialization',
    "$opts = ['allowed_classes' => false]; $opts = $_POST['options']; unserialize($_GET['data'], $opts);"
  )
  vulnerable(
    'reports options whose allowed_classes field is mutated',
    "$opts = ['allowed_classes' => false]; $opts['allowed_classes'] = true; unserialize($_GET['data'], $opts);"
  )
  vulnerable(
    'does not use options assigned after the sink',
    "unserialize($_GET['data'], $opts); $opts = ['allowed_classes' => false];"
  )
  vulnerable(
    'reports options made unsafe on one branch',
    "$opts = ['allowed_classes' => false]; if ($_GET['flag']) { $opts = ['allowed_classes' => true]; } unserialize($_GET['data'], $opts);"
  )
  vulnerable(
    'reports options that an unknown by-reference callee can mutate',
    "$opts = ['allowed_classes' => false]; mutate($opts); unserialize($_GET['data'], $opts);"
  )
  vulnerable(
    'respects the final duplicate allowed_classes entry',
    "unserialize($_GET['data'], ['allowed_classes' => false, 'allowed_classes' => true]);"
  )
  vulnerable(
    'invalidates options modified through a reference',
    "$opts = ['allowed_classes' => false]; $alias =& $opts; $alias['allowed_classes'] = true; unserialize($_GET['data'], $opts);"
  )
  vulnerable(
    'tracks references created before safe options are assigned',
    "$alias =& $opts; $opts = ['allowed_classes' => false]; $alias['allowed_classes'] = true; unserialize($_GET['data'], $opts);"
  )
  vulnerable(
    'does not assume short circuit option assignment executes',
    "$opts = $_POST['options']; $_GET['flag'] && ($opts = ['allowed_classes' => false]); unserialize($_GET['data'], $opts);"
  )
  vulnerable(
    'invalidates options written by a builtin output argument',
    "$opts = ['allowed_classes' => false]; getimagesize('/tmp/image', $opts); unserialize($_GET['data'], $opts);"
  )

  for (const sink of ['igbinary_unserialize', 'yaml_parse', 'yaml_parse_file']) {
    vulnerable(`reports ${sink}`, `${sink}($_GET['data']);`)
  }
  vulnerable(
    'does not apply allowed_classes to igbinary',
    "igbinary_unserialize($_GET['data'], ['allowed_classes' => false]);"
  )

  const filesystemFunctions: Record<string, string> = {
    file_exists: '',
    is_file: '',
    is_dir: '',
    is_readable: '',
    filesize: '',
    filetype: '',
    filemtime: '',
    stat: '',
    lstat: '',
    file_get_contents: '',
    fopen: ", 'rb'",
    md5_file: '',
    sha1_file: '',
    getimagesize: '',
    exif_read_data: '',
    unlink: '',
    copy: ", '/tmp/copy'",
  }
  for (const [sink, extra] of Object.entries(filesystemFunctions)) {
    vulnerable(`reports a user-controlled wrapper at ${sink}`, `${sink}($_GET['path']${extra});`)
  }
  vulnerable('checks the destination path of copy', "copy('/tmp/source', $_POST['destination']);")
  vulnerable('reports explicit phar prefix concatenation', "file_exists('phar://' . $_GET['path']);")
  vulnerable('reports a case insensitive explicit Phar scheme', "file_exists('PHAR://' . $_GET['path']);")
  vulnerable('reports a partial prefix that can complete the scheme', "file_exists('ph' . $_GET['path']);")
  vulnerable('does not accept a safe trailing suffix as a leading prefix', "file_exists($_GET['path'] . '/safe/file');")
  safe('ignores a fixed ordinary path', "file_exists('/var/www/uploads/file.txt');")
  safe('suppresses a leading absolute path', "file_exists('/var/www/uploads/' . $_GET['path']);")
  safe('suppresses a leading relative path', "file_exists('./uploads/' . $_GET['path']);")
  safe('suppresses a magic directory prefix', "file_exists(__DIR__ . '/' . $_GET['path']);")
  safe('suppresses a deployment directory constant prefix', "file_exists(UPLOAD_DIR . '/' . $_GET['path']);")
  safe(
    'resolves a declared directory prefix',
    "const UPLOAD_DIR = '/srv/uploads'; file_exists(UPLOAD_DIR . '/' . $_GET['path']);"
  )
  vulnerable(
    'does not trust a directory constant explicitly set to phar',
    "const UPLOAD_DIR = 'phar://'; file_exists(UPLOAD_DIR . $_GET['path']);"
  )
  vulnerable(
    'does not treat an uppercase variable as a constant',
    "$UPLOAD_DIR = $_GET['directory']; file_exists($UPLOAD_DIR . '/' . $_GET['path']);"
  )
  safe('tracks an assigned fixed leading prefix', "$p = '/srv/uploads/' . $_GET['path']; file_exists($p);")
  safe('suppresses basename directly at the sink', "file_exists(basename($_GET['path']));")
  safe('tracks assigned basename results', "$p = basename($_GET['path']); file_exists($p);")
  safe('suppresses realpath results', "$p = realpath($_GET['path']); file_exists($p);")
  vulnerable(
    'does not bless the original path when realpath result is discarded',
    "$p = $_GET['path']; realpath($p); file_exists($p);"
  )
  vulnerable(
    'does not compose basename into a fresh explicit scheme',
    "file_exists('phar://' . basename($_GET['path']));"
  )
  vulnerable(
    'does not retain basename safety after reassignment',
    "$p = basename($_GET['path']); $p = $_POST['path']; file_exists($p);"
  )

  safe(
    'accepts terminating stripos return guard',
    "$p = $_GET['path']; if (stripos($p, 'phar://') !== false) { return; } file_exists($p);"
  )
  safe(
    'accepts terminating stripos throw guard',
    "$p = $_GET['path']; if (stripos($p, 'phar://') !== false) { throw new Exception(); } file_exists($p);"
  )
  safe(
    'accepts terminating stripos exit guard',
    "$p = $_GET['path']; if (stripos($p, 'phar://') !== false) { exit; } file_exists($p);"
  )
  safe(
    'accepts terminating stripos die guard',
    "$p = $_GET['path']; if (stripos($p, 'phar://') !== false) { die('invalid'); } file_exists($p);"
  )
  safe(
    'accepts normalized str_starts_with rejection',
    "$p = $_GET['path']; if (str_starts_with(strtolower($p), 'phar://')) { return; } file_exists($p);"
  )
  safe(
    'accepts generic scheme rejection',
    "$p = $_GET['path']; if (strpos($p, '://') !== false) { return; } file_exists($p);"
  )
  safe(
    'accepts a strict preg_match allowlist rejection guard',
    "$p = $_GET['path']; if (!preg_match('/^[a-zA-Z0-9._-]+$/', $p)) { return; } file_exists($p);"
  )
  safe(
    'accepts preg_match explicitly requiring one match',
    "$p = $_GET['path']; if (preg_match('/^[a-zA-Z0-9._-]+$/', $p) !== 1) { return; } file_exists($p);"
  )
  safe(
    'accepts a safe branch guarded by scheme absence',
    "$p = $_GET['path']; if (stripos($p, 'phar://') === false) { file_exists($p); }"
  )
  safe(
    'accepts an else branch after scheme rejection',
    "$p = $_GET['path']; if (stripos($p, 'phar://') !== false) { error_log('invalid'); } else { file_exists($p); }"
  )
  safe(
    'accepts disjunctive rejection covering the scheme',
    "$p = $_GET['path']; if (stripos($p, 'phar://') !== false || $_GET['bad']) { return; } file_exists($p);"
  )
  safe(
    'keeps a copied validated path safe',
    "$p = $_GET['path']; if (stripos($p, 'phar://') !== false) { return; } $copy = $p; $p = $_GET['other']; file_exists($copy);"
  )
  safe(
    'suppresses guarded filesystem calls in a function',
    "function inspect($p) { if (stripos($p, 'phar://') !== false) { return; } file_exists($p); }"
  )
  safe(
    'suppresses a guarded filesystem call in a class method',
    "class Inspector { public function inspect($p) { if (stripos($p, 'phar://') !== false) { return; } file_exists($p); } }"
  )
  vulnerable(
    'rejects a guard checking a different variable',
    "$p = $_GET['path']; $q = $_GET['other']; if (stripos($q, 'phar://') !== false) { return; } file_exists($p);"
  )
  vulnerable(
    'rejects a guard after the sink',
    "$p = $_GET['path']; file_exists($p); if (stripos($p, 'phar://') !== false) { return; }"
  )
  vulnerable(
    'rejects a logging-only guard',
    "$p = $_GET['path']; if (stripos($p, 'phar://') !== false) { error_log('invalid'); } file_exists($p);"
  )
  vulnerable(
    'rejects path reassignment after validation',
    "$p = $_GET['path']; if (stripos($p, 'phar://') !== false) { return; } $p = $_POST['path']; file_exists($p);"
  )
  vulnerable(
    'rejects validation established on only one branch',
    "$p = $_GET['path']; if ($_GET['flag']) { if (stripos($p, 'phar://') !== false) { return; } } file_exists($p);"
  )
  vulnerable(
    'rejects conjunctive rejection that can be bypassed',
    "$p = $_GET['path']; if (stripos($p, 'phar://') !== false && $_GET['flag']) { return; } file_exists($p);"
  )
  vulnerable(
    'rejects a condition that can mutate the path after checking it',
    "$p = $_GET['path']; if (stripos($p, 'phar://') !== false || mutate($p)) { return; } file_exists($p);"
  )
  vulnerable(
    'rejects a nonterminating nested conditional return',
    "$p = $_GET['path']; if (stripos($p, 'phar://') !== false) { if ($_GET['flag']) { return; } } file_exists($p);"
  )
  vulnerable(
    'rejects a case sensitive Phar-only search',
    "$p = $_GET['path']; if (strpos($p, 'phar://') !== false) { return; } file_exists($p);"
  )
  vulnerable(
    'rejects an offset search that skips the scheme',
    "$p = $_GET['path']; if (stripos($p, 'phar://', 4) !== false) { return; } file_exists($p);"
  )
  vulnerable(
    'rejects a broad preg_match pattern',
    "$p = $_GET['path']; if (!preg_match('/^.+$/', $p)) { return; } file_exists($p);"
  )
  vulnerable(
    'rejects a multiline allowlist bypass',
    "$p = $_GET['path']; if (!preg_match('/^[a-zA-Z0-9._-]+$/m', $p)) { return; } file_exists($p);"
  )
  vulnerable(
    'invalidates a validated path through a reference alias',
    "$alias =& $p; $p = $_GET['path']; if (stripos($p, 'phar://') !== false) { return; } $alias = $_POST['path']; file_exists($p);"
  )
  vulnerable(
    'does not let one guarded call suppress the next reassigned call',
    "$p = $_GET['path']; if (stripos($p, 'phar://') !== false) { return; } file_exists($p); $p = $_POST['path']; file_exists($p);"
  )
  vulnerable(
    'does not apply path guards to direct deserialization',
    "$p = $_GET['data']; if (stripos($p, 'phar://') !== false) { return; } unserialize($p);"
  )

  it('loads the opt-in pack without the default PHP pack', async function () {
    const findings = await scan("unserialize($_GET['data']);", true)
    assert.ok(findings.length >= 1)
    assert.ok(findings.every((finding) => finding.type === CHECKER))
  })

  it('runs the actual CLI with standalone --checkerIds and built-in rules', function () {
    const file = path.join(directory, 'standalone.php')
    const report = path.join(directory, 'standalone-report')
    fs.writeFileSync(
      file,
      "<?php\nunserialize($_GET['data']);\nfile_exists($_POST['path']);\nunserialize($_GET['data'], ['allowed_classes' => false]);\nfile_exists(__DIR__ . '/' . $_GET['path']);\n"
    )
    const result = spawnSync(
      process.execPath,
      [
        '-r',
        path.join(ROOT, 'node_modules/tsx/dist/cjs/index.cjs'),
        path.join(ROOT, 'src/main.ts'),
        file,
        '--language',
        'php',
        '--checkerIds',
        CHECKER,
        '--report',
        report,
      ],
      { cwd: ROOT, encoding: 'utf8', timeout: 45000, maxBuffer: 4 * 1024 * 1024 }
    )
    assert.ifError(result.error)
    assert.strictEqual(result.status, 0, result.stdout + result.stderr)
    const summary = JSON.parse(fs.readFileSync(path.join(report, 'scan_summary.json'), 'utf8'))
    assert.strictEqual(summary.findingCount, 2, JSON.stringify(summary))
    assert.ok(!result.stdout.includes('Successfully loaded 0 checker'))
  })
})
