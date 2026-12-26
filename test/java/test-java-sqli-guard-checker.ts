import assert from 'assert'
import fs from 'fs'
import path from 'path'
import { spawnSync } from 'child_process'
import { before, describe, it } from 'mocha'
import { isSafeJavaSqlCall, JavaSqlNode } from '../../src/checker/taint/java/java-sqli-guards'

const { parseSingleFile } = require('../../src/engine/parser/java/java-ast-builder')
const Checker = require('../../src/checker/taint/java/java-sqli-guard-checker')
const ROOT = path.resolve(__dirname, '../..')
const ID = 'taint_flow_java_sqli_guard'

function parse(body: string, fields = '', parameters = 'String input, java.sql.Statement stmt'): JavaSqlNode {
  const ast = parseSingleFile(
    `import java.util.Set; import java.util.UUID;
class Demo { ${fields} void test(${parameters}) { ${body} } }`,
    { sourcefile: 'Demo.java' }
  )
  const attach = (node: JavaSqlNode, parent?: JavaSqlNode): void => {
    for (const [key, value] of Object.entries(node)) {
      if (['parent', 'loc', '_meta'].includes(key)) continue
      for (const child of Array.isArray(value) ? value : [value]) {
        if (child && typeof child === 'object' && child.type) attach(child, node)
      }
    }
    node.parent = parent
  }
  attach(ast)
  return ast
}

function calls(ast: JavaSqlNode, method = 'executeQuery'): JavaSqlNode[] {
  const found: JavaSqlNode[] = []
  const visit = (node: JavaSqlNode): void => {
    if (node.callee?.property?.name === method) found.push(node)
    for (const [key, value] of Object.entries(node)) {
      if (['parent', 'loc', '_meta'].includes(key)) continue
      for (const child of Array.isArray(value) ? value : [value]) {
        if (child && typeof child === 'object' && child.type) visit(child)
      }
    }
  }
  visit(ast)
  return found
}

const safeCases: [string, string, string?][] = [
  ['literal SQL', 'stmt.executeQuery("SELECT id FROM users");'],
  ['literal SQL alias', 'String sql = "SELECT id FROM users"; stmt.executeQuery(sql);'],
  ['JDBC placeholder SQL', 'stmt.executeQuery("SELECT id FROM users WHERE id = ?");'],
  ...[
    'Integer.parseInt',
    'Long.parseLong',
    'Integer.valueOf',
    'Long.valueOf',
    'UUID.fromString',
    'java.lang.Integer.parseInt',
    'java.util.UUID.fromString',
  ].map((parser): [string, string] => [
    parser,
    `stmt.executeQuery("SELECT id FROM users WHERE id = " + ${parser}(input));`,
  ]),
  ['numeric local', 'int id = Integer.parseInt(input); stmt.executeQuery("SELECT " + id);'],
  [
    'parsed String local',
    'String id = Integer.valueOf(input).toString(); stmt.executeQuery("SELECT " + Integer.parseInt(id));',
  ],
  ['numeric alias chain', 'int id = Integer.parseInt(input); int other = id; stmt.executeQuery("SELECT " + other);'],
  ['numeric primitive cast', 'stmt.executeQuery("SELECT " + (long) Integer.parseInt(input));'],
  ['literal concatenation', 'stmt.executeQuery("SELECT " + "id");'],
  ['inline Set allowlist', 'if (!Set.of("id", "name").contains(input)) return; stmt.executeQuery("SELECT " + input);'],
  [
    'local Set allowlist',
    'Set<String> cols = Set.of("id", "name"); if (!cols.contains(input)) throw new IllegalArgumentException(); stmt.executeQuery("SELECT " + input);',
  ],
  [
    'final class allowlist',
    'if (!ALLOWED_COLS.contains(input)) return; stmt.executeQuery("SELECT " + input);',
    'static final Set<String> ALLOWED_COLS = Set.of("id", "name");',
  ],
  [
    'qualified final class allowlist',
    'if (!this.ALLOWED_COLS.contains(input)) return; stmt.executeQuery("SELECT " + input);',
    'final Set<String> ALLOWED_COLS = Set.of("id", "name");',
  ],
  ['positive guarded branch', 'if (Set.of("id", "name").contains(input)) stmt.executeQuery("SELECT " + input);'],
  [
    'positive guard with else return',
    'if (Set.of("id", "name").contains(input)) {} else return; stmt.executeQuery("SELECT " + input);',
  ],
  [
    'nested terminating block',
    'if (!Set.of("id").contains(input)) { { throw new IllegalArgumentException(); } } stmt.executeQuery("SELECT " + input);',
  ],
  [
    'sort direction allowlist',
    'if (!Set.of("ASC", "DESC").contains(input)) return; stmt.executeQuery("SELECT id FROM users ORDER BY id " + input);',
  ],
  [
    'validated alias',
    'if (!Set.of("id").contains(input)) return; String col = input; stmt.executeQuery("SELECT " + col);',
  ],
  [
    'constant switch mapping',
    'String col; switch(input) { case "name": col = "name"; break; default: col = "id"; } stmt.executeQuery("SELECT " + col);',
  ],
  [
    'switch with rejecting default',
    'String col; switch(input) { case "name": col = "name"; break; default: throw new IllegalArgumentException(); } stmt.executeQuery("SELECT " + col);',
  ],
  [
    'if constant mapping',
    'String col; if (input.isEmpty()) col = "id"; else col = "name"; stmt.executeQuery("SELECT " + col);',
  ],
  [
    'both branches parse',
    'long col; if (input.isEmpty()) col = Integer.parseInt(input); else col = Long.parseLong(input); stmt.executeQuery("SELECT " + col);',
  ],
  [
    'all SQL components proven',
    'if (!Set.of("id").contains(input)) return; stmt.executeQuery("SELECT " + input + " WHERE n = " + Integer.parseInt(input));',
  ],
  ['safe replacement assignment', 'String sql = input; sql = "SELECT id FROM users"; stmt.executeQuery(sql);'],
  ['safe compound SQL', 'String sql = "SELECT "; sql += Integer.parseInt(input); stmt.executeQuery(sql);'],
  ['final literal class SQL', 'stmt.executeQuery(SQL);', 'static final String SQL = "SELECT id FROM users";'],
]

const unsafeCases: [string, string, string?][] = [
  ['placeholder mixed with raw SQL', 'stmt.executeQuery("SELECT id FROM users WHERE id = ? ORDER BY " + input);'],
  [
    'mutable field parser lookalike',
    'stmt.executeQuery("SELECT " + Integer.parseInt(input));',
    'CustomParser Integer;',
  ],
  [
    'mutable field guard',
    'if (!Set.of("id").contains(col)) return; reset(); stmt.executeQuery("SELECT " + col);',
    'String col;',
  ],
  ['mutable field assignment', 'col = "id"; reset(); stmt.executeQuery("SELECT " + col);', 'String col;'],
  [
    'side effect inside SQL expression',
    'if (!Set.of("id").contains(input)) return; stmt.executeQuery("SELECT " + Integer.parseInt(input = request.getParameter("col")) + input);',
  ],
  [
    'side effect inside SQL assignment',
    'if (!Set.of("id").contains(input)) return; String sql = "SELECT " + Integer.parseInt(input = request.getParameter("col")) + input; stmt.executeQuery(sql);',
  ],
  ['raw input', 'stmt.executeQuery(input);'],
  ['raw concatenation', 'stmt.executeQuery("SELECT " + input);'],
  ['quote deletion', `stmt.executeQuery("SELECT " + input.replace("'", ""));`],
  ['comment deletion', 'stmt.executeQuery("SELECT " + input.replace("--", ""));'],
  ['regex deletion', 'stmt.executeQuery("SELECT " + input.replaceAll("[^a-z]", ""));'],
  ['String cast', 'stmt.executeQuery("SELECT " + (String) input);'],
  ['Number lookalike helper', 'stmt.executeQuery("SELECT " + Numbers.parseInt(input));'],
  ['partial numeric construction', 'stmt.executeQuery("SELECT " + Integer.parseInt(input) + input);'],
  ['ignored parse result', 'Integer.parseInt(input); stmt.executeQuery("SELECT " + input);'],
  [
    'parsed local overwritten',
    'String col = "" + Integer.parseInt(input); col = input; stmt.executeQuery("SELECT " + col);',
  ],
  ['nonterminating check', 'if (!Set.of("id").contains(input)) log.warn(input); stmt.executeQuery("SELECT " + input);'],
  [
    'conditional termination',
    'if (!Set.of("id").contains(input)) { if (input.isEmpty()) return; } stmt.executeQuery("SELECT " + input);',
  ],
  ['late allowlist', 'stmt.executeQuery("SELECT " + input); if (!Set.of("id").contains(input)) return;'],
  [
    'guarded variable reassigned',
    'if (!Set.of("id").contains(input)) return; input = request.getParameter("col"); stmt.executeQuery("SELECT " + input);',
  ],
  [
    'guarded variable compound reassigned',
    'if (!Set.of("id").contains(input)) return; input += request.getParameter("col"); stmt.executeQuery("SELECT " + input);',
  ],
  [
    'prevalidation SQL materialization',
    'String sql = "SELECT " + input; if (!Set.of("id").contains(input)) return; stmt.executeQuery(sql);',
  ],
  [
    'prevalidation alias',
    'String col = input; if (!Set.of("id").contains(input)) return; stmt.executeQuery("SELECT " + col);',
  ],
  [
    'different variable checked',
    'String col = request.getParameter("col"); if (!Set.of("id").contains(col)) return; stmt.executeQuery("SELECT " + input);',
  ],
  ['unknown allowlist', 'if (!ALLOWED_COLS.contains(input)) return; stmt.executeQuery("SELECT " + input);'],
  [
    'mutable class allowlist',
    'if (!ALLOWED_COLS.contains(input)) return; stmt.executeQuery("SELECT " + input);',
    'Set<String> ALLOWED_COLS = Set.of("id");',
  ],
  [
    'runtime allowlist',
    'Set<String> cols = Set.of(input); if (!cols.contains(input)) return; stmt.executeQuery("SELECT " + input);',
  ],
  [
    'unsafe allowlist literal',
    `if (!Set.of("id", "name DESC; SELECT x").contains(input)) return; stmt.executeQuery("SELECT " + input);`,
  ],
  [
    'reassigned allowlist',
    'Set<String> cols = Set.of("id"); cols = request.getColumns(); if (!cols.contains(input)) return; stmt.executeQuery("SELECT " + input);',
  ],
  [
    'one unchecked SQL fragment',
    'String extra = request.getParameter("extra"); if (!Set.of("id").contains(input)) return; stmt.executeQuery("SELECT " + input + extra);',
  ],
  ['wrong guard polarity', 'if (Set.of("id").contains(input)) return; stmt.executeQuery("SELECT " + input);'],
  [
    'guard only on one branch',
    'if (input.isEmpty()) { if (!Set.of("id").contains(input)) return; } stmt.executeQuery("SELECT " + input);',
  ],
  [
    'caught rejection',
    'try { if (!Set.of("id").contains(input)) throw new IllegalArgumentException(); } catch (Exception e) {} stmt.executeQuery("SELECT " + input);',
  ],
  [
    'loop guard may never run',
    'while (flag) { if (!Set.of("id").contains(input)) return; } stmt.executeQuery("SELECT " + input);',
  ],
  [
    'loop assignment invalidates',
    'if (!Set.of("id").contains(input)) return; while(flag) input = request.getParameter("col"); stmt.executeQuery("SELECT " + input);',
  ],
  [
    'switch missing default',
    'String col = input; switch(input) { case "name": col = "name"; break; } stmt.executeQuery("SELECT " + col);',
  ],
  [
    'switch runtime default',
    'String col; switch(input) { case "name": col = "name"; break; default: col = input; } stmt.executeQuery("SELECT " + col);',
  ],
  [
    'switch overwritten',
    'String col; switch(input) { case "name": col = "name"; break; default: col = "id"; } col = input; stmt.executeQuery("SELECT " + col);',
  ],
  [
    'one unsafe mapping branch',
    'String col; if (input.isEmpty()) col = "id"; else col = input; stmt.executeQuery("SELECT " + col);',
  ],
  [
    'unrelated nested method',
    'Runnable r = new Runnable() { public void run() { Integer.parseInt(input); } }; stmt.executeQuery("SELECT " + input);',
  ],
  ['shadowed Integer', 'Object Integer = helper; stmt.executeQuery("SELECT " + Integer.parseInt(input));'],
  [
    'shadowed Set',
    'Object Set = helper; if (!Set.of("id").contains(input)) return; stmt.executeQuery("SELECT " + input);',
  ],
  [
    'same-file parser lookalike',
    'stmt.executeQuery("SELECT " + Integer.parseInt(input));',
    'class Integer { static String parseInt(String value) { return value; } }',
  ],
  [
    'nested assignment invalidates',
    'if (!Set.of("id").contains(input)) return; log.info(input = request.getParameter("col")); stmt.executeQuery("SELECT " + input);',
  ],
  ['parameter shadows class allowlist', 'stmt.executeQuery("SELECT " + input);', 'static final String input = "id";'],
  [
    'empty switch default',
    'String col = input; switch(input) { case "name": col = "name"; break; default: } stmt.executeQuery("SELECT " + col);',
  ],
  [
    'conditional switch break',
    'String col = input; switch(input) { case "name": if(flag) break; col = "name"; break; default: col = "id"; } stmt.executeQuery("SELECT " + col);',
  ],
  [
    'side effect inside guard test',
    'if (!(Set.of("id").contains(input) && check(input = request.getParameter("col")))) return; stmt.executeQuery("SELECT " + input);',
  ],
  [
    'qualified class receiver shadowed',
    'Object java = helper; stmt.executeQuery("SELECT " + java.lang.Integer.parseInt(input));',
  ],
]

describe('Java SQLi guard proofs (parser-backed)', () => {
  for (const [name, body, fields] of safeCases) {
    it(`suppresses ${name}`, () => {
      const sink = calls(parse(body, fields))[0]
      assert.ok(sink, 'fixture must contain a SQL sink')
      assert.strictEqual(isSafeJavaSqlCall(sink), true)
    })
  }
  for (const [name, body, fields] of unsafeCases) {
    it(`retains ${name}`, () => {
      const sink = calls(parse(body, fields))[0]
      assert.ok(sink, 'fixture must contain a SQL sink')
      assert.strictEqual(isSafeJavaSqlCall(sink), false)
    })
  }
  it('does not leak a guard between sinks', () => {
    const sinks = calls(
      parse(
        'stmt.executeQuery("SELECT " + input); if (!Set.of("id").contains(input)) return; stmt.executeQuery("SELECT " + input); input = request.getParameter("col"); stmt.executeQuery("SELECT " + input);'
      )
    )
    assert.deepStrictEqual(
      sinks.map((sink) => isSafeJavaSqlCall(sink)),
      [false, true, false]
    )
  })
  it('suppresses numeric primitive parameters', () => {
    const sink = calls(parse('stmt.executeQuery("SELECT " + input);', '', 'int input, java.sql.Statement stmt'))[0]
    assert.strictEqual(isSafeJavaSqlCall(sink), true)
  })
  it('cannot prove a detached identifier safe', () => {
    assert.strictEqual(isSafeJavaSqlCall({ arguments: [{ type: 'Identifier', name: 'input' }] }), false)
  })
  it('does not mistake a no-argument prepared execution for SQL text', () => {
    assert.strictEqual(isSafeJavaSqlCall({ arguments: [] }), false)
  })
})

// Independent API oracle: SQL text is at index 0 for every listed overload family.
const sinks: [string, string][] = [
  ...['executeQuery', 'executeUpdate', 'execute', 'addBatch'].map((method): [string, string] => [
    'java.sql.Statement',
    method,
  ]),
  ...['prepareStatement', 'prepareCall'].map((method): [string, string] => ['java.sql.Connection', method]),
  ...['query', 'queryForObject', 'queryForList', 'update', 'execute'].map((method): [string, string] => [
    'org.springframework.jdbc.core.JdbcTemplate',
    method,
  ]),
  ...['javax.persistence.EntityManager', 'jakarta.persistence.EntityManager'].flatMap((type) =>
    ['createNativeQuery', 'createQuery'].map((method): [string, string] => [type, method])
  ),
  ...['createSQLQuery', 'createNativeQuery', 'createQuery'].map((method): [string, string] => [
    'org.hibernate.Session',
    method,
  ]),
]

describe('Java SQLi opt-in registration and defaults', () => {
  it('loads fallback rules under its own checker identity', () => {
    const checker = new Checker({})
    assert.strictEqual(checker.getCheckerId(), ID)
    assert.strictEqual(checker.checkerRuleConfigContent.sinks.FuncCallTaintSink.length, sinks.length)
    assert.strictEqual(checker.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource.length, 6)
  })
  it('gives separate checker instances independent fallback rules', () => {
    const first = new Checker({})
    const second = new Checker({})
    first.checkerRuleConfigContent.sinks.FuncCallTaintSink[0].args.push('1')
    assert.deepStrictEqual(second.checkerRuleConfigContent.sinks.FuncCallTaintSink[0].args, ['0'])
  })
  it('registers immediately after antql_getdefinition', () => {
    const config = JSON.parse(fs.readFileSync(path.join(ROOT, 'resource/checker/checker-config.json'), 'utf8'))
    assert.strictEqual(
      config[config.findIndex((entry: any) => entry.checkerId === 'antql_getdefinition') + 1].checkerId,
      ID
    )
  })
  it('registers its pack immediately after taint-flow-express', () => {
    const packs = JSON.parse(fs.readFileSync(path.join(ROOT, 'resource/checker/checker-pack-config.json'), 'utf8'))
    const pack = packs[packs.findIndex((entry: any) => entry.checkerPackId === 'taint-flow-express') + 1]
    assert.strictEqual(pack.checkerPackId, 'taint-flow-java-sqli-guard')
    assert.ok(pack.checkerIds.includes(ID))
    assert.ok(
      packs
        .filter((entry: any) => entry.checkerPackId !== pack.checkerPackId)
        .every((entry: any) => !entry.checkerIds.includes(ID))
    )
  })
  it('keeps fallback and example rules identical', () => {
    const example = JSON.parse(
      fs.readFileSync(path.join(ROOT, 'resource/example-rule-config/rule_config_java_sqli_guard.json'), 'utf8')
    )[0]
    assert.deepStrictEqual(example, { checkerIds: [ID], ...Checker.javaSqliGuardDefaults() })
  })
  it('does not share mutable fallback rules across instances', () => {
    const first = Checker.javaSqliGuardDefaults()
    first.sinks.FuncCallTaintSink[0].args.push('1')
    assert.deepStrictEqual(Checker.javaSqliGuardDefaults().sinks.FuncCallTaintSink[0].args, ['0'])
  })
})

describe('Java SQLi full analyzer / SARIF integration', function () {
  this.timeout(120000)
  let findings: Set<number>
  let expected: { name: string; line: number; report: boolean }[]
  before(() => {
    const reportParent = path.join(ROOT, 'report')
    fs.mkdirSync(reportParent, { recursive: true })
    const root = fs.mkdtempSync(path.join(reportParent, 'java-sqli-guard-'))
    try {
      const source = path.join(root, 'source')
      fs.mkdirSync(source)
      const methods: { name: string; type: string; body: string; report: boolean }[] = sinks.map(
        ([type, method], index) => ({
          name: `unsafe${index}`,
          type,
          body: `db.${method}("SELECT id FROM users WHERE name = '" + input + "'");`,
          report: true,
        })
      )
      methods.push(
        {
          name: 'safePrepared',
          type: 'java.sql.Connection',
          body: 'java.sql.PreparedStatement ps = db.prepareStatement("SELECT id FROM users WHERE name = ?"); ps.setString(1, input); ps.executeQuery();',
          report: false,
        },
        {
          name: 'safeTemplate',
          type: 'org.springframework.jdbc.core.JdbcTemplate',
          body: 'db.query("SELECT id FROM users WHERE name = ?", new Object[]{input}, mapper);',
          report: false,
        },
        {
          name: 'safeJpaBind',
          type: 'javax.persistence.EntityManager',
          body: 'db.createQuery("FROM User WHERE name = :name").setParameter("name", input);',
          report: false,
        },
        ...['Integer.parseInt', 'Long.parseLong', 'Integer.valueOf', 'UUID.fromString'].map((parser, index) => ({
          name: `safeParse${index}`,
          type: 'java.sql.Statement',
          body: `db.executeQuery("SELECT id FROM users WHERE id = '" + ${parser}(input) + "'");`,
          report: false,
        })),
        {
          name: 'safeAllowlist',
          type: 'java.sql.Statement',
          body: 'if (!ALLOWED_COLS.contains(input)) return; db.executeQuery("SELECT " + input + " FROM users");',
          report: false,
        },
        {
          name: 'safeSwitch',
          type: 'java.sql.Statement',
          body: 'String col; switch(input) { case "name": col = "name"; break; default: col = "id"; } db.executeQuery("SELECT " + col + " FROM users");',
          report: false,
        },
        {
          name: 'ineffectiveQuote',
          type: 'java.sql.Statement',
          body: `db.executeQuery("SELECT " + input.replace("'", ""));`,
          report: true,
        },
        {
          name: 'ineffectiveComment',
          type: 'java.sql.Statement',
          body: 'db.executeQuery("SELECT " + input.replace("--", ""));',
          report: true,
        },
        {
          name: 'nonterminating',
          type: 'java.sql.Statement',
          body: 'if (!ALLOWED_COLS.contains(input)) System.out.println(input); db.executeQuery("SELECT " + input);',
          report: true,
        },
        {
          name: 'late',
          type: 'java.sql.Statement',
          body: 'db.executeQuery("SELECT " + input); if (!ALLOWED_COLS.contains(input)) return;',
          report: true,
        },
        {
          name: 'reassigned',
          type: 'java.sql.Statement',
          body: 'String col = input; if (!ALLOWED_COLS.contains(col)) return; col = input; db.executeQuery("SELECT " + col);',
          report: true,
        },
        { name: 'unrelatedApi', type: 'demo.Other', body: 'db.executeQuery("SELECT " + input);', report: false },
        {
          name: 'servletFallback',
          type: 'java.sql.Statement',
          body: 'db.executeQuery("SELECT " + request.getParameter("col"));',
          report: true,
        }
      )
      const lines = [
        'package demo;',
        'import java.util.Set; import java.util.UUID;',
        'class Demo {',
        'static final Set<String> ALLOWED_COLS = Set.of("id", "name");',
      ]
      expected = methods.map((method) => {
        lines.push(
          `void ${method.name}(String input, ${method.type} db, javax.servlet.http.HttpServletRequest request) {`
        )
        lines.push(method.body)
        const line = lines.length
        lines.push('}')
        return { name: method.name, line, report: method.report }
      })
      lines.push('}')
      fs.writeFileSync(path.join(source, 'Demo.java'), lines.join('\n'))
      const rules = [
        {
          checkerIds: [ID],
          entrypoints: methods.map(({ name }) => ({
            packageName: 'demo.Demo',
            functionName: name,
            filePath: '/Demo.java',
          })),
          sources: {
            TaintSource: methods
              .filter(({ name }) => name !== 'servletFallback')
              .map(({ name }) => ({ path: 'input', scopeFile: '/Demo.java', scopeFunc: name })),
          },
        },
      ]
      const rulePath = path.join(root, 'rules.json')
      fs.writeFileSync(rulePath, JSON.stringify(rules))
      const output = path.join(root, 'scan')
      const args = [
        source.replace(/\\/g, '/'),
        '--ruleConfigFile',
        rulePath,
        '--language',
        'java',
        '--checkerPackIds',
        'taint-flow-java-sqli-guard',
        '--entrypointMode',
        'ONLY_CUSTOM',
        '--report',
        output,
      ]
      const child = spawnSync(
        process.execPath,
        [
          '-r',
          './node_modules/tsx/dist/cjs/index.cjs',
          '-e',
          `require('./src/interface/starter').execute(null, ${JSON.stringify(args)}).catch(e => { console.error(e); process.exitCode = 1; });`,
        ],
        { cwd: ROOT, encoding: 'utf8', timeout: 100000, maxBuffer: 12 * 1024 * 1024 }
      )
      assert.strictEqual(child.status, 0, `${child.error || ''}\n${child.stdout}\n${child.stderr}`)
      assert.ok(fs.existsSync(path.join(output, 'report.sarif')), `${child.stdout}\n${child.stderr}`)
      const sarif = JSON.parse(fs.readFileSync(path.join(output, 'report.sarif'), 'utf8'))
      const results = sarif.runs.flatMap((run: any) => run.results)
      findings = new Set(results.map((result: any) => result.locations[0].physicalLocation.region.startLine))
      assert.strictEqual(results.length, findings.size, 'findings must be deduplicated per sink')
      assert.ok(
        results.every((result: any) => result.sinkInfo.sinkAttribute.includes('CWE-89')),
        'findings must carry the SQL injection attribute'
      )
    } finally {
      fs.rmSync(root, { recursive: true, force: true })
    }
  })
  for (let index = 0; index < sinks.length; index++) {
    it(`reports SQL text taint at ${sinks[index].join('.')}`, () => {
      assert.strictEqual(findings.has(expected[index].line), true)
    })
  }
  it('suppresses every proven safe pattern and retains ineffective guards in actual SARIF', () => {
    for (const item of expected) assert.strictEqual(findings.has(item.line), item.report, item.name)
    assert.strictEqual(findings.size, expected.filter((item) => item.report).length)
  })
})
