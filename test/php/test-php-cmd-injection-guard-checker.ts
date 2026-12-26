import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { after, before, describe, it } from 'mocha'
import { Parser } from '@ant-yasa/uast-parser-php'
import {
  getPhpCommandSink,
  isPhpCommandGuarded,
  PHP_COMMAND_SINKS,
  type PhpCommandNode,
} from '../../src/checker/taint/php/php-cmd-injection-guards'

const ROOT = path.resolve(__dirname, '../..')
const ID = 'taint_flow_php_cmd_injection_guard'
const PROCESS_IMPORT = 'use Symfony\\Component\\Process\\Process;'
interface Case {
  name: string
  body: string
  guarded: boolean
  // Scan only executable fixtures; structural edge cases still use the real PHP parser.
  scan?: boolean
  imports?: string
  sinkCount?: number
  guardedSinks?: boolean[]
}

const cases: Case[] = [
  ...[
    ['exec', "exec('git log ' . $v);"],
    ['shell_exec', "shell_exec('git log ' . $v);"],
    ['system', "system('git log ' . $v);"],
    ['passthru', "passthru('git log ' . $v);"],
    ['popen', "popen('git log ' . $v, 'r');"],
    ['proc_open', 'proc_open($v, [], $pipes);'],
    ['pcntl_exec', 'pcntl_exec($v, []);'],
  ].map(([name, body]) => ({ name: `raw ${name}`, body, guarded: false, scan: true })),
  { name: 'uppercase global sink', body: "\\EXEC('git log ' . $v);", guarded: false, scan: true },
  {
    name: 'shell factory string',
    body: 'Process::fromShellCommandline($v);',
    imports: PROCESS_IMPORT,
    guarded: false,
    scan: true,
  },
  { name: 'Process string constructor', body: 'new Process($v);', imports: PROCESS_IMPORT, guarded: false, scan: true },
  {
    name: 'fully qualified Process constructor',
    body: 'new \\Symfony\\Component\\Process\\Process($v);',
    guarded: false,
    scan: true,
  },
  {
    name: 'aliased Process constructor',
    body: 'new Worker($v);',
    imports: 'use Symfony\\Component\\Process\\Process as Worker;',
    guarded: false,
    scan: true,
  },
  {
    name: 'aliased shell factory',
    body: 'Worker::fromShellCommandline($v);',
    imports: 'use Symfony\\Component\\Process\\Process as Worker;',
    guarded: false,
    scan: true,
  },
  { name: 'escaped argument', body: "exec('git log ' . escapeshellarg($v));", guarded: true, scan: true },
  {
    name: 'multiple escaped arguments',
    body: "exec('git log ' . escapeshellarg($v) . ' ' . escapeshellarg($w));",
    guarded: true,
    scan: true,
  },
  { name: 'escaped executable', body: 'exec(escapeshellarg($v));', guarded: false, scan: true },
  {
    name: 'escaped executable with argument',
    body: "exec(escapeshellarg($v) . ' status');",
    guarded: false,
    scan: true,
  },
  {
    name: 'one unescaped argument',
    body: "exec('git log ' . escapeshellarg($v) . ' ' . $w);",
    guarded: false,
    scan: true,
  },
  { name: 'missing executable boundary', body: "exec('git' . escapeshellarg($v));", guarded: false, scan: true },
  {
    name: 'double quoted escaping context',
    body: `exec('git log "' . escapeshellarg($v) . '"');`,
    guarded: false,
    scan: true,
  },
  { name: 'shell prefix before escaping', body: "exec('sh -c ' . escapeshellarg($v));", guarded: false, scan: true },
  {
    name: 'shell metacharacters in prefix',
    body: "exec('git status; git log ' . escapeshellarg($v));",
    guarded: false,
  },
  {
    name: 'escaped value alias',
    body: "$arg = escapeshellarg($v); exec('git log ' . $arg);",
    guarded: true,
    scan: true,
  },
  { name: 'command alias', body: "$cmd = 'git log ' . escapeshellarg($v); exec($cmd);", guarded: true, scan: true },
  {
    name: 'escaped alias overwritten',
    body: "$arg = escapeshellarg($v); $arg = $w; exec('git log ' . $arg);",
    guarded: false,
    scan: true,
  },
  {
    name: 'escaped snapshot survives source reassignment',
    body: "$arg = escapeshellarg($v); $v = $w; exec('git log ' . $arg);",
    guarded: true,
    scan: true,
  },
  { name: 'escapeshellcmd alone', body: "exec('git log ' . escapeshellcmd($v));", guarded: false, scan: true },
  {
    name: 'str_replace is ineffective',
    body: "exec('git log ' . str_replace(';', '', $v));",
    guarded: false,
    scan: true,
  },
  { name: 'addslashes is ineffective', body: "exec('git log ' . addslashes($v));", guarded: false, scan: true },
  { name: 'proc_open argv', body: "proc_open(['/usr/bin/git', 'status', $v], [], $pipes);", guarded: true, scan: true },
  {
    name: 'legacy array syntax',
    body: "proc_open(array('/usr/bin/git', 'status', $v), [], $pipes);",
    guarded: true,
    scan: true,
  },
  {
    name: 'argv alias',
    body: "$cmd = ['/usr/bin/git', 'status', $v]; proc_open($cmd, [], $pipes);",
    guarded: true,
    scan: true,
  },
  {
    name: 'argv executable reassignment',
    body: "$cmd = ['/usr/bin/git', $v]; $cmd[0] = $w; proc_open($cmd, [], $pipes);",
    guarded: false,
    scan: true,
  },
  { name: 'argv tainted executable', body: 'proc_open([$v, $w], [], $pipes);', guarded: false, scan: true },
  {
    name: 'argv escaped executable',
    body: 'proc_open([escapeshellarg($v), $w], [], $pipes);',
    guarded: false,
    scan: true,
  },
  ...['sh', '/bin/sh', 'bash', '/usr/bin/bash', 'cmd', 'cmd.exe', 'powershell.exe', 'pwsh', 'env', 'busybox'].map(
    (shell) => ({
      name: `argv shell ${shell}`,
      body: `proc_open(['${shell}', '-c', $v], [], $pipes);`,
      guarded: false,
      scan: true,
    })
  ),
  { name: 'pcntl_exec argv', body: "pcntl_exec('/usr/bin/git', [$v]);", guarded: true, scan: true },
  { name: 'pcntl_exec shell', body: "pcntl_exec('/bin/sh', ['-c', $v]);", guarded: false, scan: true },
  { name: 'pcntl_exec dynamic executable', body: 'pcntl_exec($v, [$w]);', guarded: false, scan: true },
  {
    name: 'Process argv',
    body: "new Process(['git', 'status', $v]);",
    imports: PROCESS_IMPORT,
    guarded: true,
    scan: true,
  },
  {
    name: 'Process shell argv',
    body: "new Process(['sh', '-c', $v]);",
    imports: PROCESS_IMPORT,
    guarded: false,
    scan: true,
  },
  {
    name: 'Process dynamic executable',
    body: 'new Process([$v, $w]);',
    imports: PROCESS_IMPORT,
    guarded: false,
    scan: true,
  },
  {
    name: 'shell factory escaped argument',
    body: "Process::fromShellCommandline('git log ' . escapeshellarg($v));",
    imports: PROCESS_IMPORT,
    guarded: true,
    scan: true,
  },
  {
    name: 'shell factory cannot use argv guard',
    body: "Process::fromShellCommandline(['git', $v]);",
    imports: PROCESS_IMPORT,
    guarded: false,
  },
  { name: 'empty argv', body: 'proc_open([], [], $pipes);', guarded: false },
  { name: 'associative argv', body: "proc_open(['bin' => 'git', 'arg' => $v], [], $pipes);", guarded: false },
  { name: 'sparse argv', body: "proc_open([1 => 'git', 3 => $v], [], $pipes);", guarded: false },
  { name: 'duplicate argv keys', body: "proc_open([0 => 'git', 0 => $v], [], $pipes);", guarded: false },
  { name: 'unpacked argv', body: "proc_open(['git', ...$v], [], $pipes);", guarded: false },
  { name: 'reference argv', body: "proc_open(['git', &$v], [], $pipes);", guarded: false },
  { name: 'integer cast', body: "exec('git log -n ' . (int)$v);", guarded: true, scan: true },
  { name: 'integer long cast', body: "exec('git log -n ' . (integer)$v);", guarded: true, scan: true },
  { name: 'intval', body: "exec('git log -n ' . intval($v));", guarded: true, scan: true },
  { name: 'intval with radix', body: "exec('git log -n ' . intval($v, 10));", guarded: true, scan: true },
  { name: 'cast alias', body: "$n = (int)$v; exec('git log -n ' . $n);", guarded: true, scan: true },
  { name: 'cast reassignment', body: "$n = (int)$v; $n = $w; exec('git log -n ' . $n);", guarded: false, scan: true },
  { name: 'string cast ineffective', body: "exec('git log ' . (string)$v);", guarded: false, scan: true },
  {
    name: 'strict allowlist return',
    body: "if (!in_array($v, ['status', 'diff'], true)) { return; } exec('git ' . $v);",
    guarded: true,
    scan: true,
  },
  {
    name: 'strict allowlist exit',
    body: "if (!in_array($v, ['status', 'diff'], true)) { exit; } exec('git ' . $v);",
    guarded: true,
    scan: true,
  },
  {
    name: 'strict allowlist throw',
    body: "if (!in_array($v, ['status', 'diff'], true)) { throw new Exception(); } exec('git ' . $v);",
    guarded: true,
    scan: true,
  },
  {
    name: 'allowlist positive branch',
    body: "if (in_array($v, ['status', 'diff'], true)) { exec('git ' . $v); }",
    guarded: true,
    scan: true,
  },
  {
    name: 'allowlist negative branch',
    body: "if (in_array($v, ['status', 'diff'], true)) { return; } else { exec('git ' . $v); }",
    guarded: false,
    scan: true,
  },
  {
    name: 'loose allowlist',
    body: "if (!in_array($v, ['status', 'diff'])) { return; } exec('git ' . $v);",
    guarded: false,
    scan: true,
  },
  {
    name: 'false strict flag',
    body: "if (!in_array($v, ['status', 'diff'], false)) { return; } exec('git ' . $v);",
    guarded: false,
    scan: true,
  },
  {
    name: 'dynamic allowlist',
    body: "if (!in_array($v, $w, true)) { return; } exec('git ' . $v);",
    guarded: false,
    scan: true,
  },
  {
    name: 'unsafe allowlist text',
    body: "if (!in_array($v, ['status', 'diff '], true)) { return; } exec('git ' . $v);",
    guarded: false,
  },
  { name: 'empty allowlist', body: "if (!in_array($v, [], true)) { return; } exec('git ' . $v);", guarded: false },
  {
    name: 'ctype_digit return',
    body: "if (!ctype_digit($v)) { return; } exec('git log -n ' . $v);",
    guarded: true,
    scan: true,
  },
  {
    name: 'ctype_digit die',
    body: "if (!ctype_digit($v)) { die('invalid'); } exec('git log -n ' . $v);",
    guarded: true,
    scan: true,
  },
  {
    name: 'ctype_digit boolean equality',
    body: "if (ctype_digit($v) === false) { return; } exec('git log -n ' . $v);",
    guarded: true,
    scan: true,
  },
  {
    name: 'ctype_digit boolean inequality',
    body: "if (ctype_digit($v) !== true) { return; } exec('git log -n ' . $v);",
    guarded: true,
    scan: true,
  },
  {
    name: 'regex return',
    body: "if (!preg_match('/^[a-zA-Z0-9._-]+$/', $v)) { return; } exec('git log ' . $v);",
    guarded: true,
    scan: true,
  },
  {
    name: 'regex strict result',
    body: "if (preg_match('/^[a-zA-Z0-9._-]+$/', $v) !== 1) { return; } exec('git log ' . $v);",
    guarded: true,
    scan: true,
  },
  {
    name: 'regex D anchor',
    body: "if (!preg_match('/^[a-zA-Z0-9._-]+$/D', $v)) { return; } exec('git log ' . $v);",
    guarded: true,
    scan: true,
  },
  {
    name: 'unanchored regex',
    body: "if (!preg_match('/[a-zA-Z0-9._-]+/', $v)) { return; } exec('git log ' . $v);",
    guarded: false,
    scan: true,
  },
  {
    name: 'multiline regex',
    body: "if (!preg_match('/^[a-zA-Z0-9._-]+$/m', $v)) { return; } exec('git log ' . $v);",
    guarded: false,
    scan: true,
  },
  {
    name: 'wildcard regex',
    body: "if (!preg_match('/^.+$/', $v)) { return; } exec('git log ' . $v);",
    guarded: false,
    scan: true,
  },
  {
    name: 'regex error-only check',
    body: "if (preg_match('/^[a-zA-Z0-9._-]+$/', $v) === false) { return; } exec('git log ' . $v);",
    guarded: false,
    scan: true,
  },
  {
    name: 'regex zero-only check',
    body: "if (preg_match('/^[a-zA-Z0-9._-]+$/', $v) === 0) { return; } exec('git log ' . $v);",
    guarded: false,
    scan: true,
  },
  {
    name: 'nonterminating validation',
    body: "if (!ctype_digit($v)) { echo 'invalid'; } exec('git log ' . $v);",
    guarded: false,
    scan: true,
  },
  {
    name: 'late validation',
    body: "exec('git log ' . $v); if (!ctype_digit($v)) { return; }",
    guarded: false,
    scan: true,
  },
  {
    name: 'reassignment after validation',
    body: "if (!ctype_digit($v)) { return; } $v = $w; exec('git log ' . $v);",
    guarded: false,
    scan: true,
  },
  {
    name: 'compound assignment after validation',
    body: "if (!ctype_digit($v)) { return; } $v .= $w; exec('git log ' . $v);",
    guarded: false,
    scan: true,
  },
  {
    name: 'validation of different variable',
    body: "if (!ctype_digit($w)) { return; } exec('git log ' . $v);",
    guarded: false,
    scan: true,
  },
  {
    name: 'guard in unrelated branch',
    body: "if ($w) { if (!ctype_digit($v)) { return; } } exec('git log ' . $v);",
    guarded: false,
    scan: true,
  },
  {
    name: 'unknown call can mutate validated argument',
    body: "if (!ctype_digit($v)) { return; } update_value($v); exec('git log ' . $v);",
    guarded: false,
  },
  {
    name: 'prevalidation alias is not validated',
    body: "$copy = $v; if (!ctype_digit($v)) { return; } exec('git log ' . $copy);",
    guarded: false,
    scan: true,
  },
  {
    name: 'postvalidation copy',
    body: "if (!ctype_digit($v)) { return; } $copy = $v; exec('git log ' . $copy);",
    guarded: true,
    scan: true,
  },
  {
    name: 'reference alias after validation',
    body: "$copy =& $v; if (!ctype_digit($v)) { return; } $copy = $w; exec('git log ' . $v);",
    guarded: false,
  },
  {
    name: 'array reference invalidates token proof',
    body: "$refs = [&$v]; if (!ctype_digit($v)) { return; } $refs[0] = $w; exec('git log ' . $v);",
    guarded: false,
  },
  {
    name: 'constructor can mutate validated input',
    body: "if (!ctype_digit($v)) { return; } new Mutator($v); exec('git log ' . $v);",
    guarded: false,
  },
  {
    name: 'include invalidates local proofs',
    body: "if (!ctype_digit($v)) { return; } include $w; exec('git log ' . $v);",
    guarded: false,
  },
  {
    name: 'extract invalidates local proofs',
    body: "if (!ctype_digit($v)) { return; } extract($w); exec('git log ' . $v);",
    guarded: false,
  },
  {
    name: 'regex output can overwrite validated variable',
    body: "if (!ctype_digit($v)) { return; } preg_match('/./', $w, $v); exec('git log ' . $v);",
    guarded: false,
  },
  {
    name: 'output variable invalidates argv proof',
    body: "$cmd = ['git', $v]; exec('git status', $cmd); proc_open($cmd, [], $pipes);",
    guarded: false,
    sinkCount: 2,
    guardedSinks: [true, false],
  },
  {
    name: 'boolean conjunction validates both',
    body: "if (ctype_digit($v) && ctype_digit($w)) { exec('git log ' . $v . ' ' . $w); }",
    guarded: true,
    scan: true,
  },
  {
    name: 'boolean disjunction does not validate both',
    body: "if (ctype_digit($v) || ctype_digit($w)) { exec('git log ' . $v . ' ' . $w); }",
    guarded: false,
    scan: true,
  },
  {
    name: 'terminating compound rejection',
    body: "if (!ctype_digit($v) || !ctype_digit($w)) { return; } exec('git log ' . $v . ' ' . $w);",
    guarded: true,
    scan: true,
  },
  {
    name: 'both branches preserve numeric value',
    body: "$n = (int)$v; if ($w) { $n = intval($v); } exec('git log ' . $n);",
    guarded: true,
    scan: true,
  },
  {
    name: 'one branch overwrites numeric value',
    body: "$n = (int)$v; if ($w) { $n = $v; } exec('git log ' . $n);",
    guarded: false,
    scan: true,
  },
  {
    name: 'loop write invalidates proof',
    body: "if (!ctype_digit($v)) { return; } while ($w) { exec('git log ' . $v); $v = $w; }",
    guarded: false,
  },
  {
    name: 'caught exception cannot establish proof after try',
    body: "try { if (!ctype_digit($v)) { throw new Exception(); } } catch (Exception $e) {} exec('git log ' . $v);",
    guarded: false,
  },
  {
    name: 'guard inside try before sink',
    body: "try { if (!ctype_digit($v)) { throw new Exception(); } exec('git log ' . $v); } catch (Exception $e) {}",
    guarded: true,
  },
  {
    name: 'nested function does not inherit outer validation',
    body: "if (!ctype_digit($v)) { return; } function local_cmd($v) { exec('git log ' . $v); }",
    guarded: false,
  },
  {
    name: 'condition reassignment invalidates validation',
    body: "if (ctype_digit($v) && ($v = $w)) { exec('git log ' . $v); }",
    guarded: false,
    scan: true,
  },
  {
    name: 'condition mutation invalidates validation',
    body: "if (ctype_digit($v) && update_value($v)) { exec('git log ' . $v); }",
    guarded: false,
  },
  {
    name: 'bare validator does not dominate',
    body: "ctype_digit($v); exec('git log ' . $v);",
    guarded: false,
    scan: true,
  },
  {
    name: 'canonical regex with command suffix',
    body: "if (!preg_match('/^[a-zA-Z0-9._-]+$/', $v)) { return; } exec('git log ' . $v . ' --oneline');",
    guarded: false,
    scan: true,
  },
  {
    name: 'absolute regex with command suffix',
    body: "if (!preg_match('/^[a-zA-Z0-9._-]+$/D', $v)) { return; } exec('git log ' . $v . ' --oneline');",
    guarded: true,
    scan: true,
  },
  {
    name: 'newline in static escaping context',
    body: 'exec(\'git log \' . escapeshellarg($v) . "\\n");',
    guarded: false,
    scan: true,
  },
  {
    name: 'newline in constant allowlist',
    body: "if (!in_array($v, [\"status\\n\", 'diff'], true)) { return; } exec('git ' . $v);",
    guarded: false,
    scan: true,
  },
  {
    name: 'unsafe branch followed by constant reassignment',
    body: "$n = (int)$v; if ($w) { $n = $v; } $n = 'status'; exec('git ' . $n);",
    guarded: true,
    scan: true,
  },
  {
    name: 'unsafe branch followed by numeric reassignment',
    body: "$n = (int)$v; if ($w) { $n = $v; } $n = intval($w); exec('git log -n ' . $n);",
    guarded: true,
    scan: true,
  },
  {
    name: 'helper argument propagation',
    body: "function history_unsafe($arg) { exec('git log ' . $arg); } history_unsafe($v);",
    guarded: false,
    scan: true,
  },
  {
    name: 'helper argument escaping',
    body: "function history_safe($arg) { exec('git log ' . escapeshellarg($arg)); } history_safe($v);",
    guarded: true,
    scan: true,
  },
  {
    name: 'more than one hundred independent sinks',
    body: Array.from({ length: 120 }, () => "exec('git log ' . $v);").join('\n'),
    guarded: false,
    scan: true,
    sinkCount: 120,
  },
  { name: 'literal command', body: "exec('git status');", guarded: true, scan: true },
  { name: 'non-command output argument', body: "exec('git status', $v);", guarded: true, scan: true },
  {
    name: 'non-command proc_open environment',
    body: "proc_open(['git', 'status'], [], $pipes, null, $v);",
    guarded: true,
    scan: true,
  },
]

function walk(node: PhpCommandNode, visit: (node: PhpCommandNode) => void): void {
  visit(node)
  for (const key of Object.keys(node)) {
    if (['parent', 'loc', '_meta'].includes(key)) continue
    const value = node[key]
    for (const child of Array.isArray(value) ? value : [value]) {
      if (child?.type) {
        child.parent = node
        walk(child, visit)
      }
    }
  }
}

function source(test: Case): string {
  return `<?php\n${test.imports || ''}\n$v = $_GET['v'];\n$w = $_POST['w'];\n${test.body}\n`
}

describe('PHP command injection contextual guards', function () {
  const parser = new Parser()
  before(async function () {
    await parser.init()
  })
  for (const test of cases) {
    it(test.name, function () {
      const ast = parser.parse(source(test)) as PhpCommandNode
      const sinks: PhpCommandNode[] = []
      walk(ast, (node) => {
        if (getPhpCommandSink(node)) sinks.push(node)
      })
      assert.strictEqual(sinks.length, test.sinkCount || 1, 'Unexpected recognized sink count')
      sinks.forEach((sink, index) =>
        assert.strictEqual(isPhpCommandGuarded(sink), test.guardedSinks?.[index] ?? test.guarded)
      )
    })
  }

  for (const body of [
    'log_message($v);',
    'new Process($v);',
    'Other::fromShellCommandline($v);',
    'custom\\exec($v);',
  ]) {
    it(`does not match unrelated call: ${body}`, function () {
      const ast = parser.parse(`<?php ${body}`) as PhpCommandNode
      walk(ast, (node) => {
        assert.strictEqual(getPhpCommandSink(node), undefined)
      })
    })
  }

  it('is independent of source position metadata', function () {
    const ast = parser.parse(source(cases.find((test) => test.name === 'ctype_digit return')!)) as PhpCommandNode
    let sink: PhpCommandNode | undefined
    walk(ast, (node) => {
      delete node.loc
      if (getPhpCommandSink(node)) sink = node
    })
    assert.strictEqual(isPhpCommandGuarded(sink!), true)
  })

  it('fails closed for an unknown expression', function () {
    assert.strictEqual(
      isPhpCommandGuarded({
        type: 'CallExpression',
        callee: { type: 'Identifier', name: 'exec' },
        arguments: [{ type: 'Unknown' }],
      }),
      false
    )
  })

  it('handles a detached sink without parent links', function () {
    assert.strictEqual(
      isPhpCommandGuarded({
        type: 'CallExpression',
        callee: { type: 'Identifier', name: 'exec' },
        arguments: [{ type: 'Identifier', name: 'v' }],
      }),
      false
    )
  })

  it('registers immediately after the requested anchor and stays outside checker packs', function () {
    const registry = JSON.parse(fs.readFileSync(path.join(ROOT, 'resource/checker/checker-config.json'), 'utf8'))
    const index = registry.findIndex((entry: any) => entry.checkerId === ID)
    assert.strictEqual(registry[index - 1].checkerId, 'taint_flow_egg_input')
    assert.strictEqual(registry.filter((entry: any) => entry.checkerId === ID).length, 1)
    const packs = fs.readFileSync(path.join(ROOT, 'resource/checker/checker-pack-config.json'), 'utf8')
    assert.ok(!packs.includes(ID))
  })

  it('keeps the example rules and built-in fallback sinks aligned', function () {
    const rules = JSON.parse(
      fs.readFileSync(path.join(ROOT, 'resource/example-rule-config/rule_config_php_cmd_injection_guard.json'), 'utf8')
    )
    assert.deepStrictEqual(rules[0].checkerIds, [ID])
    assert.deepStrictEqual(
      rules[0].sinks.FuncCallTaintSink.map((rule: any) => rule.fsig),
      [...PHP_COMMAND_SINKS]
    )
    assert.ok(rules[0].sinks.FuncCallTaintSink.every((rule: any) => !rule.sanitizerIds))
  })
})

describe('PHP command injection real YASA CLI and SARIF', function () {
  this.timeout(180000)
  let temporary: string
  const scanCases = cases.filter((test) => test.scan)
  const reports = new Map<string, any>()

  before(function () {
    fs.mkdirSync(path.join(ROOT, 'report'), { recursive: true })
    temporary = fs.mkdtempSync(path.join(ROOT, 'report', 'php-command-'))
    const fixtures = path.join(temporary, 'cases')
    fs.mkdirSync(fixtures)
    scanCases.forEach((test, index) => fs.writeFileSync(path.join(fixtures, `case-${index}.php`), source(test)))
    for (const mode of ['fallback', 'example']) {
      const output = path.join(temporary, mode)
      const args = [
        '-r',
        './node_modules/tsx/dist/cjs/index.cjs',
        './src/main.ts',
        '--sourcePath',
        fixtures,
        '--language',
        'php',
        '--analyzer',
        'PhpAnalyzer',
        '--checkerIds',
        ID,
        '--report',
        output,
      ]
      if (mode === 'example')
        args.push(
          '--ruleConfigFile',
          path.join(ROOT, 'resource/example-rule-config/rule_config_php_cmd_injection_guard.json')
        )
      // PHP text is input to static analysis only; these tests never execute PHP commands.
      const child = spawnSync(process.execPath, args, {
        cwd: ROOT,
        encoding: 'utf8',
        timeout: 150000,
        maxBuffer: 64 * 1024 * 1024,
      })
      fs.writeFileSync(path.join(temporary, `${mode}.log`), `${child.stdout || ''}\n${child.stderr || ''}`)
      assert.ifError(child.error)
      assert.strictEqual(child.status, 0, `${mode} CLI failed: ${child.stderr}\n${child.stdout?.slice(-4000)}`)
      assert.ok(child.stdout.includes(`Successfully loaded 1 checker(s): [${ID}]`))
      assert.ok(
        !/Error occured in:|ERROR occurred|symbolInterpret failed|No checker loaded/.test(child.stdout + child.stderr),
        'Analyzer hook failed'
      )
      const sarif = JSON.parse(fs.readFileSync(path.join(output, 'report.sarif'), 'utf8'))
      reports.set(mode, sarif)
      const summary = JSON.parse(fs.readFileSync(path.join(output, 'scan_summary.json'), 'utf8'))
      assert.strictEqual(summary.fileCount, scanCases.length)
      assert.ok(summary.entryPointCount >= scanCases.length)
      assert.ok(summary.markedSourceCount >= scanCases.length)
    }
  })

  after(function () {
    if (temporary) fs.rmSync(temporary, { recursive: true, force: true })
  })

  for (const mode of ['fallback', 'example']) {
    scanCases.forEach((test, index) => {
      it(`${mode} SARIF: ${test.name}`, function () {
        const results = reports.get(mode).runs.flatMap((run: any) => run.results || [])
        const fileResults = results.filter((result: any) =>
          result.locations.some((location: any) => {
            const uri = decodeURIComponent(location.physicalLocation.artifactLocation.uri).replace(/\\/g, '/')
            return uri.endsWith(`/case-${index}.php`)
          })
        )
        assert.strictEqual(fileResults.length > 0, !test.guarded, `Unexpected finding count for ${test.name}`)
        if (test.sinkCount) {
          assert.strictEqual(
            new Set(fileResults.map((result: any) => result.locations[0].physicalLocation.region.startLine)).size,
            test.sinkCount
          )
        }
        for (const result of fileResults) {
          assert.deepStrictEqual(result.sinkInfo.sinkAttribute, ['CWE-78'])
          assert.ok(PHP_COMMAND_SINKS.some((sink) => sink === result.sinkInfo.sinkRule))
          assert.ok(result.locations[0].physicalLocation.region.startLine >= 5)
          const flow = result.codeFlows?.[0]?.threadFlows?.[0]?.locations
          assert.ok(flow?.length >= 2, 'SARIF must preserve source and sink')
        }
      })
    })
    it(`${mode} SARIF contains only the explicitly selected checker`, function () {
      const sarif = reports.get(mode)
      assert.strictEqual(sarif.version, '2.1.0')
      const results = sarif.runs.flatMap((run: any) => run.results || [])
      const files = new Set(results.map((result: any) => result.locations[0].physicalLocation.artifactLocation.uri))
      assert.strictEqual(files.size, scanCases.filter((test) => !test.guarded).length)
      assert.ok(results.every((result: any) => result.message.text.includes('PHP OS command injection')))
    })
  }
})
