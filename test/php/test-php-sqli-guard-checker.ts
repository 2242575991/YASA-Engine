import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { after, before, describe, it } from 'mocha'
import {
  builtInPhpSqlSinks,
  isSafePhpSqlTemplate,
  matchPhpSqlSink,
  type PhpSqlNode,
} from '../../src/checker/taint/php/php-sqli-guards'

const sdk = require('@ant-yasa/uast-parser-php')
const Parser = sdk.PhpUastParser || sdk.Parser
const parser = new Parser()
const workspace = path.resolve(__dirname, '../..')
const checkerId = 'taint_flow_php_sql_injection_guard'
const packId = 'taint-flow-php-sql-injection-guard'

function descendants(node: PhpSqlNode): PhpSqlNode[] {
  const result = [node]
  for (const [key, value] of Object.entries(node)) {
    if (['parent', 'loc', '_meta', 'rrefs'].includes(key)) continue
    for (const child of Array.isArray(value) ? value : [value]) {
      if (child && typeof child.type === 'string') {
        child.parent = node
        result.push(...descendants(child))
      }
    }
  }
  return result
}

function parse(code: string): PhpSqlNode[] {
  return descendants(parser.parse(`<?php\n${code}`, { sourcefile: 'guard.php' }))
}

function query(code: string): PhpSqlNode {
  const calls = parse(code).filter(
    (node) =>
      node.type === 'CallExpression' && node.callee?.type === 'MemberAccess' && node.callee.property?.name === 'query'
  )
  assert.ok(calls.length, 'fixture must contain a query call')
  return calls[calls.length - 1]
}

type GuardCase = [string, string, string, boolean]
const guardCases: GuardCase[] = [
  [
    'mutation within condition',
    'if (!ctype_digit($id) || change_value($id)) return;',
    "'SELECT * FROM users WHERE id=' . $id",
    false,
  ],
  [
    'mutation within success condition',
    'if (ctype_digit($id) && change_value($id)) {',
    "'SELECT * FROM users WHERE id=' . $id",
    false,
  ],
  ['static SQL', '', "'SELECT * FROM users'", true],
  ['positional placeholder', '', "'SELECT * FROM users WHERE id = ?'", true],
  ['named placeholder', '', "'SELECT * FROM users WHERE id = :id'", true],
  ['integer cast', '', "'SELECT * FROM users WHERE id=' . (int)$id", true],
  ['float cast', '', "'SELECT * FROM users WHERE price=' . (float)$id", true],
  ['intval', '', "'SELECT * FROM users WHERE id=' . intval($id)", true],
  ['floatval', '', "'SELECT * FROM users WHERE price=' . floatval($id)", true],
  ['assigned cast', '$id = (int)$id;', "'SELECT * FROM users WHERE id=' . $id", true],
  ['cast alias', '$safe = intval($id); $copy = $safe;', "'SELECT * FROM users WHERE id=' . $copy", true],
  ['ctype_digit with exit', 'if (!ctype_digit($id)) { exit; }', "'SELECT * FROM users WHERE id=' . $id", true],
  ['is_numeric with return', 'if (!is_numeric($id)) { return; }', "'SELECT * FROM users WHERE id=' . $id", true],
  [
    'integer filter with throw',
    'if (filter_var($id, FILTER_VALIDATE_INT) === false) { throw new Exception(); }',
    "'SELECT * FROM users WHERE id=' . $id",
    true,
  ],
  ['integer filter return value', '', "'SELECT * FROM users WHERE id=' . filter_var($id, FILTER_VALIDATE_INT)", true],
  [
    'strict comparison to false',
    'if (ctype_digit($id) === false) { die(); }',
    "'SELECT * FROM users WHERE id=' . $id",
    true,
  ],
  ['reversed comparison', 'if (false === ctype_digit($id)) { return; }', "'SELECT * FROM users WHERE id=' . $id", true],
  ['success branch', 'if (is_numeric($id)) {', "'SELECT * FROM users WHERE id=' . $id", true],
  [
    'success with terminating else',
    'if (is_numeric($id)) {} else { return; }',
    "'SELECT * FROM users WHERE id=' . $id",
    true,
  ],
  [
    'compound rejection',
    'if (!ctype_digit($id) || !is_numeric($other)) { return; }',
    "'SELECT * FROM users WHERE id=' . $id",
    true,
  ],
  [
    'strict column allowlist',
    "if (!in_array($id, ['id', 'created_at', 'name'], true)) { return; }",
    "'SELECT * FROM users ORDER BY ' . $id",
    true,
  ],
  [
    'strict direction allowlist',
    "if (!in_array($id, ['ASC', 'DESC'], true)) { exit; }",
    "'SELECT * FROM users ORDER BY id ' . $id",
    true,
  ],
  [
    'match constant mapping',
    "$col = match($id) { 'date' => 'created_at', default => 'id' };",
    "'SELECT * FROM users ORDER BY ' . $col",
    true,
  ],
  [
    'match mapping without a default',
    "$col = match($id) { 'id' => 'id', 'date' => 'created_at' };",
    "'SELECT * FROM users ORDER BY ' . $col",
    true,
  ],
  [
    'switch constant mapping',
    "switch ($id) { case 'name': $col = 'name'; break; default: $col = 'id'; }",
    "'SELECT * FROM users ORDER BY ' . $col",
    true,
  ],
  [
    'switch fallthrough constants',
    "switch ($id) { case 'a': case 'b': $col = 'name'; break; default: $col = 'id'; }",
    "'SELECT * FROM users ORDER BY ' . $col",
    true,
  ],
  [
    'direct superglobal validation',
    "if (!ctype_digit($_GET['id'])) return;",
    "'SELECT * FROM users WHERE id=' . $_GET['id']",
    true,
  ],
  [
    'SQL assigned after validation',
    "if (!ctype_digit($id)) return; $sql = 'SELECT * FROM users WHERE id=' . $id;",
    '$sql',
    true,
  ],
  ['raw concatenation', '', "'SELECT * FROM users WHERE id=' . $id", false],
  ['interpolation', '', '"SELECT * FROM users WHERE id=$id"', false],
  ['addslashes numeric context', '', "'SELECT * FROM users WHERE id=' . addslashes($id)", false],
  ['str_replace numeric context', '', `'SELECT * FROM users WHERE id=' . str_replace("'", '', $id)`, false],
  [
    'real escaping numeric context',
    '',
    "'SELECT * FROM users WHERE id=' . mysqli_real_escape_string($conn, $id)",
    false,
  ],
  [
    'real escaping identifier context',
    '',
    "'SELECT * FROM users ORDER BY ' . mysqli_real_escape_string($conn, $id)",
    false,
  ],
  [
    'quoted escaping remains conservative',
    '',
    `"SELECT * FROM users WHERE name='" . mysqli_real_escape_string($conn, $id) . "'"`,
    false,
  ],
  [
    'nonterminating validation',
    "if (!ctype_digit($id)) { error_log('bad id'); }",
    "'SELECT * FROM users WHERE id=' . $id",
    false,
  ],
  ['standalone validation', 'ctype_digit($id);', "'SELECT * FROM users WHERE id=' . $id", false],
  [
    'validation of another variable',
    'if (!ctype_digit($other)) return;',
    "'SELECT * FROM users WHERE id=' . $id",
    false,
  ],
  ['validation with wrong polarity', 'if (ctype_digit($id)) return;', "'SELECT * FROM users WHERE id=' . $id", false],
  [
    'allowlist without strict flag',
    "if (!in_array($id, ['id', 'name'])) return;",
    "'SELECT * FROM users ORDER BY ' . $id",
    false,
  ],
  [
    'allowlist false flag',
    "if (!in_array($id, ['id', 'name'], false)) return;",
    "'SELECT * FROM users ORDER BY ' . $id",
    false,
  ],
  ['dynamic allowlist', 'if (!in_array($id, $allowed, true)) return;', "'SELECT * FROM users ORDER BY ' . $id", false],
  [
    'dynamic allowlist element',
    "if (!in_array($id, ['id', $_GET['col']], true)) return;",
    "'SELECT * FROM users ORDER BY ' . $id",
    false,
  ],
  [
    'nonterminating allowlist',
    "if (!in_array($id, ['id'], true)) echo 'bad';",
    "'SELECT * FROM users ORDER BY ' . $id",
    false,
  ],
  [
    'reassignment after validation',
    "if (!ctype_digit($id)) return; $id = $_POST['id'];",
    "'SELECT * FROM users WHERE id=' . $id",
    false,
  ],
  [
    'conditional reassignment',
    "if (!ctype_digit($id)) return; if ($other) { $id = $_POST['id']; }",
    "'SELECT * FROM users WHERE id=' . $id",
    false,
  ],
  [
    'SQL snapshot before validation',
    "$sql = 'SELECT * FROM users WHERE id=' . $id; if (!ctype_digit($id)) return;",
    '$sql',
    false,
  ],
  ['partially numeric template', '', "'SELECT * FROM users WHERE id=' . intval($id) . ' ORDER BY ' . $other", false],
  [
    'unsafe match arm',
    "$col = match($id) { 'id' => 'id', default => $id };",
    "'SELECT * FROM users ORDER BY ' . $col",
    false,
  ],
  [
    'switch without default',
    "switch ($id) { case 'id': $col = 'id'; break; }",
    "'SELECT * FROM users ORDER BY ' . $col",
    false,
  ],
  [
    'unsafe switch arm',
    "switch ($id) { case 'id': $col = 'id'; break; default: $col = $id; }",
    "'SELECT * FROM users ORDER BY ' . $col",
    false,
  ],
  [
    'numeric filter is not arbitrary filter',
    'if (filter_var($id, FILTER_SANITIZE_STRING) === false) return;',
    "'SELECT * FROM users WHERE id=' . $id",
    false,
  ],
  [
    'conditional termination is insufficient',
    'if (!ctype_digit($id)) { if ($other) return; }',
    "'SELECT * FROM users WHERE id=' . $id",
    false,
  ],
  [
    'loop-only validation',
    'while ($other) { if (!ctype_digit($id)) return; }',
    "'SELECT * FROM users WHERE id=' . $id",
    false,
  ],
  [
    'break is not function termination',
    'if (!ctype_digit($id)) { break; }',
    "'SELECT * FROM users WHERE id=' . $id",
    false,
  ],
  [
    'continue is not function termination',
    'if (!ctype_digit($id)) { continue; }',
    "'SELECT * FROM users WHERE id=' . $id",
    false,
  ],
  [
    'namespaced validator is not builtin',
    'if (!Custom\\ctype_digit($id)) return;',
    "'SELECT * FROM users WHERE id=' . $id",
    false,
  ],
  ['namespaced cast helper is not builtin', '', "'SELECT * FROM users WHERE id=' . Custom\\intval($id)", false],
  [
    'unknown by-reference mutator',
    'if (!ctype_digit($id)) return; change_value($id);',
    "'SELECT * FROM users WHERE id=' . $id",
    false,
  ],
  [
    'reference alias after validation',
    "if (!ctype_digit($id)) return; $alias = &$id; $alias = $_GET['next'];",
    "'SELECT * FROM users WHERE id=' . $id",
    false,
  ],
  [
    'validation after reference alias',
    "$alias = &$id; if (!ctype_digit($id)) return; $alias = $_GET['next'];",
    "'SELECT * FROM users WHERE id=' . $id",
    false,
  ],
  [
    'caught validation failure',
    'try { if (!ctype_digit($id)) throw new Exception(); } catch (Exception $e) {}',
    "'SELECT * FROM users WHERE id=' . $id",
    false,
  ],
  [
    'direct superglobal reassignment',
    "if (!ctype_digit($_GET['id'])) return; $_GET['id'] = $_POST['id'];",
    "'SELECT * FROM users WHERE id=' . $_GET['id']",
    false,
  ],
  [
    'compound assignment after validation',
    "if (!ctype_digit($id)) return; $id .= $_POST['id'];",
    "'SELECT * FROM users WHERE id=' . $id",
    false,
  ],
]

describe('Opt-in PHP SQL injection guard checker', function () {
  this.timeout(120000)
  before(async () => {
    await parser.init()
  })

  describe('parsed PHP template and dominance proofs', () => {
    for (const [name, prelude, sql, safe] of guardCases) {
      it(name, () => {
        const inBranch = ['success branch', 'mutation within success condition'].includes(name)
        const call = query(`$id = $_GET['id']; $other = $_GET['other'];
          ${prelude} $pdo->query(${sql}); ${inBranch ? '}' : ''}`)
        assert.strictEqual(isSafePhpSqlTemplate(call.arguments[0], call), safe)
      })
    }

    it('does not use validation after the query', () => {
      const call = query(
        "$id = $_GET['id']; $pdo->query('SELECT * FROM users WHERE id=' . $id); if (!ctype_digit($id)) return;"
      )
      assert.strictEqual(isSafePhpSqlTemplate(call.arguments[0], call), false)
    })

    it('does not import a guard from a different function', () => {
      const call = query(
        "function first() { $id = $_GET['id']; if (!ctype_digit($id)) return; } function second() { $pdo->query('SELECT * FROM users WHERE id=' . $id); }"
      )
      assert.strictEqual(isSafePhpSqlTemplate(call.arguments[0], call), false)
    })
  })

  describe('SQL API matching and opt-in registration', () => {
    for (const rule of builtInPhpSqlSinks()) {
      it(`matches ${rule.calleeType ? `${rule.calleeType}::` : ''}${rule.fsig} at SQL argument ${rule.args[0]}`, () => {
        const code = rule.calleeType
          ? `$handle = new ${rule.calleeType}(); $handle->${rule.fsig}($sql);`
          : `${rule.fsig}($conn, $sql);`
        const calls = parse(code).filter((node) => node.type === 'CallExpression')
        assert.deepStrictEqual(matchPhpSqlSink(calls[calls.length - 1], builtInPhpSqlSinks()), rule)
      })
    }

    for (const code of [
      '$stmt->execute([$id]);',
      "$stmt->bindParam(':id', $id);",
      "$stmt->bindValue(':id', $id);",
      '$object->query($id);',
      '$object->execute($id);',
      'Custom\\mysqli_query($conn, $sql);',
      '$PDO->query($sql);',
      '$wpdb = new Other(); $wpdb->query($sql);',
    ]) {
      it(`does not classify binding or unrelated call: ${code}`, () => {
        const calls = parse(code).filter((node) => node.type === 'CallExpression')
        const call = calls[calls.length - 1]
        assert.strictEqual(matchPhpSqlSink(call, builtInPhpSqlSinks()), undefined)
      })
    }

    it('recognizes a resolved PDO parameter with an arbitrary variable name', () => {
      const call = query('$connection->query($sql);')
      assert.strictEqual(matchPhpSqlSink(call, builtInPhpSqlSinks(), ['PDO'])?.calleeType, 'PDO')
    })

    it('tracks a declared PDO parameter through an alias when the SDK omits its type', () => {
      const code = '<?php\nfunction run(PDO $connection) { $alias = $connection; $alias->query($sql); }'
      const nodes = descendants(parser.parse(code, { sourcefile: 'typed.php' }))
      const call = nodes.find((node) => node.type === 'CallExpression')!
      assert.strictEqual(matchPhpSqlSink(call, builtInPhpSqlSinks(), [], code.split('\n'))?.calleeType, 'PDO')
    })

    it('invalidates declared receiver evidence after reassignment', () => {
      const code = '<?php\nfunction run(PDO $connection) { $connection = new Other(); $connection->query($sql); }'
      const nodes = descendants(parser.parse(code, { sourcefile: 'typed.php' }))
      const call = nodes.find((node) => node.type === 'CallExpression')!
      assert.strictEqual(matchPhpSqlSink(call, builtInPhpSqlSinks(), [], code.split('\n')), undefined)
    })

    it('recognizes case-insensitive PHP API names', () => {
      const call = parse('\\MYSQLI_QUERY($conn, $sql);').find((node) => node.type === 'CallExpression')!
      assert.strictEqual(matchPhpSqlSink(call, builtInPhpSqlSinks())?.fsig, 'mysqli_query')
    })

    it('keeps the example SQL rules identical to the built-in fallback', () => {
      const example = JSON.parse(
        fs.readFileSync(path.join(workspace, 'resource/example-rule-config/rule_config_php_sqli_guard.json'), 'utf8')
      )
      assert.deepStrictEqual(example[0].sinks.FuncCallTaintSink, builtInPhpSqlSinks())
    })

    it('inserts the checker immediately after the required Python anchor', () => {
      const config = JSON.parse(fs.readFileSync(path.join(workspace, 'resource/checker/checker-config.json'), 'utf8'))
      const index = config.findIndex((entry: any) => entry.checkerId === 'taint_flow_python_script_input')
      assert.strictEqual(config[index + 1].checkerId, checkerId)
    })

    it('inserts the pack after the required anchor and leaves default packs opt-in free', () => {
      const config = JSON.parse(
        fs.readFileSync(path.join(workspace, 'resource/checker/checker-pack-config.json'), 'utf8')
      )
      const index = config.findIndex((entry: any) => entry.checkerPackId === 'taint-flow-python-default')
      assert.strictEqual(config[index + 1].checkerPackId, packId)
      for (const pack of config.filter((entry: any) => entry.checkerPackId !== packId)) {
        assert.ok(!pack.checkerIds.includes(checkerId))
      }
    })
  })

  describe('scanner integration with real sources, propagation and SARIF', () => {
    const scratch = path.join(workspace, 'report', 'php-sqli-guard-tests')
    const fixtures: Record<string, [string, number]> = {
      typed_pdo_parameter: [
        "function typed_pdo(PDO $connection) { $connection->query('SELECT * FROM users WHERE id=' . $_GET['id']); }",
        1,
      ],
      typed_mysqli_parameter: [
        "function typed_mysqli(mysqli $connection) { $connection->query('SELECT * FROM users WHERE id=' . $_GET['id']); }",
        1,
      ],
      ineffective_terminating_nonstrict: [
        "$col = $_GET['col']; if (!in_array($col, ['id', 'name'])) return; mysqli_query($conn, 'SELECT * FROM users ORDER BY ' . $col);",
        1,
      ],
      ineffective_reassignment: [
        "$id = $_GET['id']; if (!ctype_digit($id)) return; $id = $_POST['id']; mysqli_query($conn, 'SELECT * FROM users WHERE id=' . $id);",
        1,
      ],
      uncapped_findings: [
        Array.from(
          { length: 12 },
          (_, index) => `mysqli_query($conn, 'SELECT * FROM table_${index} WHERE id=' . $_GET['id']);`
        ).join('\n'),
        12,
      ],
      ...Object.fromEntries(
        builtInPhpSqlSinks().map((rule) => {
          const sql = "'SELECT * FROM users WHERE id=' . $_GET['id']"
          const code = rule.calleeType
            ? `$handle = new ${rule.calleeType}(); $handle->${rule.fsig}(${sql});`
            : `${rule.fsig}($conn, ${sql});`
          return [`api_${rule.calleeType || 'global'}_${rule.fsig}`, [code, 1]]
        })
      ),
      pdo_concat: ["$pdo = new PDO('dsn'); $pdo->query('SELECT * FROM users WHERE id=' . $_GET['id']);", 1],
      pdo_interpolation: [
        "$id = $_GET['id']; $pdo = new PDO('dsn'); $pdo->exec(\"DELETE FROM users WHERE id=$id\");",
        1,
      ],
      unsafe_prepare: [
        "$pdo = new PDO('dsn'); $stmt = $pdo->prepare(\"SELECT * FROM users WHERE name='\" . $_GET['name'] . \"'\"); $stmt->execute();",
        1,
      ],
      mysqli_query: ["mysqli_query($conn, 'SELECT * FROM users WHERE id=' . $_GET['id']);", 1],
      mysqli_real_query: ["mysqli_real_query($conn, 'SELECT * FROM users WHERE id=' . $_GET['id']);", 1],
      mysqli_multi_query: ["mysqli_multi_query($conn, 'SELECT * FROM users WHERE id=' . $_GET['id']);", 1],
      wordpress: ["$wpdb->get_results('SELECT * FROM users ORDER BY ' . $_GET['col']);", 1],
      thinkphp: ["Db::execute('DELETE FROM users WHERE id=' . $_GET['id']);", 1],
      laravel: ["DB::select('SELECT * FROM users WHERE id=' . $_GET['id']);", 1],
      ineffective_addslashes: ["mysqli_query($conn, 'SELECT * FROM users WHERE id=' . addslashes($_GET['id']));", 1],
      ineffective_replace: [
        "mysqli_query($conn, 'SELECT * FROM users WHERE id=' . str_replace(\"'\", '', $_GET['id']));",
        1,
      ],
      ineffective_escape: [
        "mysqli_query($conn, 'SELECT * FROM users WHERE id=' . mysqli_real_escape_string($conn, $_GET['id']));",
        1,
      ],
      safe_intval: ["mysqli_query($conn, 'SELECT * FROM users WHERE id=' . intval($_GET['id']));", 0],
      safe_cast: ["$id = (int)$_GET['id']; mysqli_query($conn, 'SELECT * FROM users WHERE id=' . $id);", 0],
      safe_execute: [
        "$pdo = new PDO('dsn'); $stmt = $pdo->prepare('SELECT * FROM users WHERE id=?'); $stmt->execute([$_GET['id']]);",
        0,
      ],
      safe_bind_param: [
        "$pdo = new PDO('dsn'); $id = $_GET['id']; $stmt = $pdo->prepare('SELECT * FROM users WHERE id=:id'); $stmt->bindParam(':id', $id); $stmt->execute();",
        0,
      ],
      safe_bind_value: [
        "$pdo = new PDO('dsn'); $stmt = $pdo->prepare('SELECT * FROM users WHERE id=:id'); $stmt->bindValue(':id', $_GET['id']); $stmt->execute();",
        0,
      ],
      safe_mysqli_binding: [
        "$db = new mysqli(); $id = $_GET['id']; $stmt = $db->prepare('SELECT * FROM users WHERE id=?'); $stmt->bind_param('s', $id); $stmt->execute();",
        0,
      ],
      safe_static: ["$pdo = new PDO('dsn'); $pdo->query('SELECT * FROM users');", 0],
      tainted_connection_only: ["mysqli_query($_GET['connection'], 'SELECT * FROM users');", 0],
      function_boundary: [
        "function sql_entry($value) { mysqli_query($conn, 'SELECT * FROM users WHERE id=' . $value); }",
        1,
      ],
      ineffective_nontermination: [
        "$id = $_GET['id']; if (!ctype_digit($id)) error_log('invalid'); mysqli_query($conn, 'SELECT * FROM users WHERE id=' . $id);",
        1,
      ],
      ineffective_late_validation: [
        "$id = $_GET['id']; mysqli_query($conn, 'SELECT * FROM users WHERE id=' . $id); if (!ctype_digit($id)) return;",
        1,
      ],
      ineffective_nonstrict: [
        "$col = $_GET['col']; if (!in_array($col, ['id', 'name'])) error_log('invalid'); mysqli_query($conn, 'SELECT * FROM users ORDER BY ' . $col);",
        1,
      ],
      safe_ctype_guard: [
        "$id = $_GET['id']; if (!ctype_digit($id)) return; mysqli_query($conn, 'SELECT * FROM users WHERE id=' . $id);",
        0,
      ],
      safe_numeric_guard: [
        "$id = $_GET['id']; if (!is_numeric($id)) return; mysqli_query($conn, 'SELECT * FROM users WHERE id=' . $id);",
        0,
      ],
      safe_strict_allowlist: [
        "$col = $_GET['col']; if (!in_array($col, ['id', 'name'], true)) return; mysqli_query($conn, 'SELECT * FROM users ORDER BY ' . $col);",
        0,
      ],
      safe_match_mapping: [
        "$col = match($_GET['col']) { 'name' => 'name', default => 'id' }; mysqli_query($conn, 'SELECT * FROM users ORDER BY ' . $col);",
        0,
      ],
      safe_switch_mapping: [
        "switch ($_GET['col']) { case 'name': $col = 'name'; break; default: $col = 'id'; } mysqli_query($conn, 'SELECT * FROM users ORDER BY ' . $col);",
        0,
      ],
    }
    let results: any[] = []
    let summary: any

    before(() => {
      assert.ok(scratch.startsWith(path.join(workspace, 'report') + path.sep))
      fs.mkdirSync(path.join(scratch, 'cases'), { recursive: true })
      for (const [name, [code]] of Object.entries(fixtures)) {
        fs.writeFileSync(path.join(scratch, 'cases', `${name}.php`), `<?php\n${code}\n`)
      }
      fs.writeFileSync(path.join(scratch, 'empty-rules.json'), '[]\n')
      // The installed 0.2.16 SDK exports Parser, while this baseline imports
      // PhpUastParser. Adapt only this isolated child; never edit shared modules.
      const program = `
        const sdk = require('@ant-yasa/uast-parser-php');
        if (!sdk.PhpUastParser) sdk.PhpUastParser = sdk.Parser;
        const { execute } = require('./src/interface/starter');
        execute(null, [${JSON.stringify(path.join(scratch, 'cases'))},
          '--language', 'php', '--checkerPackIds', '${packId}',
          '--ruleConfigFile', ${JSON.stringify(path.join(scratch, 'empty-rules.json'))},
          '--report', ${JSON.stringify(path.join(scratch, 'scan'))}
        ]).catch(error => { console.error(error); process.exitCode = 1; });
      `
      const child = spawnSync(process.execPath, ['-r', './node_modules/tsx/dist/cjs/index.cjs', '-e', program], {
        cwd: workspace,
        encoding: 'utf8',
        timeout: 90000,
        maxBuffer: 8 * 1024 * 1024,
      })
      assert.strictEqual(child.status, 0, `${child.error || ''}\n${child.stdout}\n${child.stderr}`)
      const sarif = JSON.parse(fs.readFileSync(path.join(scratch, 'scan/report.sarif'), 'utf8'))
      results = sarif.runs.flatMap((run: any) => run.results || [])
      summary = JSON.parse(fs.readFileSync(path.join(scratch, 'scan/scan_summary.json'), 'utf8'))
    })

    after(() => {
      assert.ok(scratch.startsWith(path.join(workspace, 'report') + path.sep))
      fs.rmSync(scratch, { recursive: true, force: true })
    })

    for (const [name, [, count]] of Object.entries(fixtures)) {
      it(`${name}: emits exactly ${count} finding(s) without a rule file defining SQL sinks`, () => {
        const actual = results.filter((finding) =>
          finding.locations?.some((location: any) => {
            const uri: string = location.physicalLocation?.artifactLocation?.uri || ''
            return uri.replace(/\\/g, '/').endsWith(`/${name}.php`) || uri === `${name}.php`
          })
        )
        assert.strictEqual(actual.length, count, JSON.stringify(actual))
      })
    }

    it('scans every PHP fixture and reports through the opt-in checker', () => {
      assert.strictEqual(summary.fileCount, Object.keys(fixtures).length)
      assert.ok(results.length > 0)
      assert.ok(
        results.every(
          (finding) => finding.message.text.includes('CWE-89') && finding.sinkInfo?.sinkAttribute?.includes('CWE-89')
        )
      )
    })

    it('keeps source-to-sink code flows in the SARIF findings', () => {
      assert.ok(
        results.every((finding) =>
          finding.codeFlows?.some((flow: any) => flow.threadFlows?.some((thread: any) => thread.locations?.length >= 2))
        )
      )
    })

    it('supports direct checker selection and ONLY_CUSTOM entrypoints with configured sinks', () => {
      const cases = path.join(scratch, 'custom-cases')
      const rules = path.join(scratch, 'custom-rules.json')
      const report = path.join(scratch, 'custom-scan')
      fs.mkdirSync(cases, { recursive: true })
      fs.writeFileSync(
        path.join(cases, 'input.php'),
        `<?php
        function selected() { custom_sql($conn, 'SELECT * FROM users WHERE id=' . $_GET['id']); }
        function unrelated() { mysqli_query($conn, 'SELECT * FROM users WHERE id=' . $_GET['id']); }
      `
      )
      fs.writeFileSync(
        rules,
        JSON.stringify([
          {
            checkerIds: [checkerId],
            sources: { TaintSource: [{ path: '_GET', scopeFile: 'all', scopeFunc: 'all' }] },
            sinks: { FuncCallTaintSink: [{ fsig: 'custom_sql', args: ['1'] }] },
            entrypoints: [{ filePath: 'input.php', functionName: 'selected' }],
          },
        ])
      )
      const args = [
        cases,
        '--language',
        'php',
        '--checkerIds',
        checkerId,
        '--entrypointMode',
        'ONLY_CUSTOM',
        '--ruleConfigFile',
        rules,
        '--report',
        report,
      ]
      const program = `
        const sdk = require('@ant-yasa/uast-parser-php');
        if (!sdk.PhpUastParser) sdk.PhpUastParser = sdk.Parser;
        require('./src/interface/starter').execute(null, ${JSON.stringify(args)})
          .catch(error => { console.error(error); process.exitCode = 1; });
      `
      const child = spawnSync(process.execPath, ['-r', './node_modules/tsx/dist/cjs/index.cjs', '-e', program], {
        cwd: workspace,
        encoding: 'utf8',
        timeout: 60000,
        maxBuffer: 8 * 1024 * 1024,
      })
      assert.strictEqual(child.status, 0, `${child.error || ''}\n${child.stdout}\n${child.stderr}`)
      const scan = JSON.parse(fs.readFileSync(path.join(report, 'scan_summary.json'), 'utf8'))
      const sarif = JSON.parse(fs.readFileSync(path.join(report, 'report.sarif'), 'utf8'))
      const findings = sarif.runs.flatMap((run: any) => run.results || [])
      assert.strictEqual(scan.entryPointCount, 1)
      assert.strictEqual(findings.length, 1)
      assert.strictEqual(findings[0].sinkInfo.sinkRule, 'custom_sql')
    })
  })
})
