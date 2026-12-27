import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { describe, it } from 'mocha'
import {
  analyzeGuardSource,
  CHECKER_ID,
  DEFAULT_RULE_CONFIG,
  isCompleteRegexEscape,
} from '../../src/checker/taint/js/js-deser-xxe-guards'
import type { Cwe } from '../../src/checker/taint/js/js-deser-xxe-guards'

const ROOT = path.resolve(__dirname, '../..')
const RULE_PATH = path.join(ROOT, 'resource/example-rule-config/rule_config_js_deser_xxe_guard.json')
const PRELUDE = `
const serialize = require('node-serialize');
const tojs = require('serialize-to-js');
const cryo = require('cryo');
const funcster = require('funcster');
const yaml = require('js-yaml');
const libxmljs = require('libxmljs');
const libxmljs2 = require('libxmljs2');
const xml2js = require('xml2js');
const { XMLParser } = require('fast-xml-parser');
const escapeStringRegexp = require('escape-string-regexp');
const _ = require('lodash');
const RE2 = require('re2');
`
const INLINE_ESCAPE = String.raw`input.replace(/[.*+?^$\{\}()|[\]\\]/g, '\\$&')`

interface Case {
  name: string
  body: string
  expected: Cwe[]
}
const bad = (name: string, body: string, cwe: Cwe): Case => ({ name, body, expected: [cwe] })
const good = (name: string, body: string): Case => ({ name, body, expected: [] })

const CASES: Case[] = [
  bad('node-serialize', 'serialize.unserialize(input);', 'CWE-502'),
  bad('serialize-to-js', 'tojs.deserialize(input);', 'CWE-502'),
  bad('cryo', 'cryo.parse(input);', 'CWE-502'),
  bad('funcster', 'funcster.deepDeserialize(input);', 'CWE-502'),
  bad('direct require', "require('node-serialize').unserialize(req.body.payload);", 'CWE-502'),
  bad(
    'destructured require alias',
    "const { unserialize: decode } = require('node-serialize'); decode(input);",
    'CWE-502'
  ),
  bad('method alias', 'const decode = serialize.unserialize; decode(input);', 'CWE-502'),
  bad('computed method', "serialize['unserialize'](input);", 'CWE-502'),
  bad('tainted template', 'serialize.unserialize(`prefix${input}`);', 'CWE-502'),
  bad('object serialization preserves taint', 'serialize.unserialize(JSON.stringify({ value: input }));', 'CWE-502'),
  bad(
    'JSON parsing does not sanitize executable deserialization',
    'serialize.unserialize(JSON.parse(input));',
    'CWE-502'
  ),
  good('JSON parser', 'JSON.parse(input);'),
  good('safeLoad', 'yaml.safeLoad(input);'),
  good('constant deserializer payload', "serialize.unserialize('constant');"),
  good('constant alias payload', "const payload = 'fixed'; cryo.parse(payload);"),
  bad('default YAML load', 'yaml.load(input);', 'CWE-502'),
  bad('DEFAULT_FULL_SCHEMA', 'yaml.load(input, { schema: yaml.DEFAULT_FULL_SCHEMA });', 'CWE-502'),
  bad('DEFAULT_SCHEMA', 'yaml.load(input, { schema: yaml.DEFAULT_SCHEMA });', 'CWE-502'),
  bad(
    'schema alias',
    'const schema = yaml.DEFAULT_FULL_SCHEMA; const opts = { schema }; yaml.load(input, opts);',
    'CWE-502'
  ),
  bad('unknown schema', 'yaml.load(input, options);', 'CWE-502'),
  good('JSON_SCHEMA', 'yaml.load(input, { schema: yaml.JSON_SCHEMA });'),
  good('CORE_SCHEMA', 'yaml.load(input, { schema: yaml.CORE_SCHEMA });'),
  good('FAILSAFE_SCHEMA', 'yaml.load(input, { schema: yaml.FAILSAFE_SCHEMA });'),
  good('safe schema alias', 'const safe = yaml.JSON_SCHEMA; const opts = { schema: safe }; yaml.load(input, opts);'),
  good('safe schema after unknown spread', 'yaml.load(input, { ...options, schema: yaml.CORE_SCHEMA });'),
  bad(
    'unknown spread overwrites safe schema',
    'yaml.load(input, { schema: yaml.CORE_SCHEMA, ...options });',
    'CWE-502'
  ),
  bad(
    'schema reassignment',
    'const opts = {schema: yaml.CORE_SCHEMA}; opts.schema = yaml.DEFAULT_SCHEMA; yaml.load(input, opts);',
    'CWE-502'
  ),
  bad(
    'schema object alias mutation',
    'const opts = {schema: yaml.CORE_SCHEMA}; const alias = opts; alias.schema = yaml.DEFAULT_SCHEMA; yaml.load(input, opts);',
    'CWE-502'
  ),
  good('constant YAML', "yaml.load('fixed');"),
  bad('eval parentheses', "eval('(' + input + ')');", 'CWE-502'),
  good('constant eval', "eval('({ answer: 42 })');"),
  good('shadowed eval', 'const eval = (value) => value; eval(input);'),
  bad('XML noent', 'libxmljs.parseXml(input, { noent: true });', 'CWE-611'),
  bad('XML dtdload', 'libxmljs2.parseXml(input, { dtdload: true });', 'CWE-611'),
  bad('boolean alias', 'const expand = true; libxmljs.parseXml(input, { noent: expand });', 'CWE-611'),
  bad('option alias', 'const opts = { noent: true }; const alias = opts; libxmljs.parseXml(input, alias);', 'CWE-611'),
  bad(
    'mutated options',
    'const opts = { noent: false }; const alias = opts; alias.noent = true; libxmljs.parseXml(input, opts);',
    'CWE-611'
  ),
  bad('tainted XML options', 'libxmljs.parseXml(input, options);', 'CWE-611'),
  bad('tainted XML flag', 'libxmljs.parseXml(input, { noent: req.query.expand });', 'CWE-611'),
  bad('network guard is insufficient', 'libxmljs.parseXml(input, { noent: true, nonet: true });', 'CWE-611'),
  bad('unknown XML spread last', 'libxmljs.parseXml(input, { noent: false, dtdload: false, ...options });', 'CWE-611'),
  bad(
    'Object.assign enables entities',
    'const opts = {noent: false}; Object.assign(opts, {noent: true}); libxmljs.parseXml(input, opts);',
    'CWE-611'
  ),
  good('XML defaults', 'libxmljs.parseXml(input);'),
  good('XML all disabled', 'libxmljs.parseXml(input, { noent: false, dtdload: false, nonet: true });'),
  good('XML noent omitted', 'libxmljs.parseXml(input, { nonet: true });'),
  good('XML overrides unknown spread', 'libxmljs.parseXml(input, { ...options, noent: false, dtdload: false });'),
  good('boolean false alias', 'const expand = false; libxmljs2.parseXml(input, {noent: expand});'),
  bad('xml2js explicit external entities', 'xml2js.parseString(input, { externalEntities: true });', 'CWE-611'),
  bad(
    'xml2js instance options',
    'const parser = new xml2js.Parser({resolveExternalEntities: true}); parser.parseStringPromise(input);',
    'CWE-611'
  ),
  bad(
    'fast XMLParser explicit external entities',
    'const parser = new XMLParser({allowExternalEntities: true}); parser.parse(input);',
    'CWE-611'
  ),
  good('xml2js defaults', 'xml2js.parseString(input);'),
  good('fast XMLParser defaults', 'new XMLParser().parse(input);'),
  good('processEntities is not external resolution', 'new XMLParser({processEntities: true}).parse(input);'),
  bad('raw new RegExp', 'new RegExp(req.query.q);', 'CWE-1333'),
  bad('RegExp function', "RegExp(input, 'i');", 'CWE-1333'),
  bad('RegExp constructor alias', 'const Constructor = RegExp; new Constructor(input);', 'CWE-1333'),
  bad('incomplete star removal', String.raw`new RegExp(input.replace(/\*/g, ''));`, 'CWE-1333'),
  bad('length guard alone', 'if (input.length < 20) new RegExp(input);', 'CWE-1333'),
  bad('length exit alone', 'if (input.length > 20) return; new RegExp(input);', 'CWE-1333'),
  good('escape-string-regexp', 'new RegExp(escapeStringRegexp(input));'),
  good('lodash escapeRegExp', 'new RegExp(_.escapeRegExp(input));'),
  good('inline complete escaping', `new RegExp(${INLINE_ESCAPE});`),
  good('native RegExp.escape', 'new RegExp(RegExp.escape(input));'),
  good('escaped alias', 'const pattern = escapeStringRegexp(input); new RegExp(pattern);'),
  good('RE2', 'new RE2(input);'),
  good('constant regex', "new RegExp('fixed.*');"),
  good('constant template regex', 'new RegExp(`fixed`);'),
  bad(
    'escaped then reassigned',
    'let pattern = escapeStringRegexp(input); pattern = req.query.q; new RegExp(pattern);',
    'CWE-1333'
  ),
  bad('escaped concatenated with raw', 'new RegExp(escapeStringRegexp(input) + req.query.extra);', 'CWE-1333'),
  bad(
    'shadowed helper',
    'function escapeStringRegexp(value) { return value; } new RegExp(escapeStringRegexp(input));',
    'CWE-1333'
  ),
  good('shadowed RegExp is not native sink', 'const RegExp = (value) => value; RegExp(input);'),
  good(
    'strict Set allowlist branch',
    "const allowed = new Set(['alpha', 'beta']); if (allowed.has(input)) new RegExp(input);"
  ),
  good(
    'strict Set allowlist exit',
    "const allowed = new Set(['alpha', 'beta']); if (!allowed.has(input)) throw new Error('unsupported'); new RegExp(input);"
  ),
  good(
    'strict Map keys',
    "const allowed = new Map([['alpha', 1], ['beta', 2]]); if (!allowed.has(input)) return; new RegExp(input);"
  ),
  good(
    'Map constant value selection',
    "const allowed = new Map([['alpha', '^a$'], ['beta', '^b$']]); new RegExp(allowed.get(input));"
  ),
  bad(
    'Map tainted value',
    "const allowed = new Map([['alpha', input]]); new RegExp(allowed.get('alpha'));",
    'CWE-1333'
  ),
  bad(
    'Set tainted members',
    'const allowed = new Set([input]); if (allowed.has(input)) new RegExp(input);',
    'CWE-1333'
  ),
  bad(
    'Set mutated with raw member',
    "const allowed = new Set(['alpha']); allowed.add(req.query.q); if (allowed.has(input)) new RegExp(input);",
    'CWE-1333'
  ),
  bad(
    'Set alias mutation',
    "const allowed = new Set(['alpha']); const alias = allowed; alias.add(input); if (allowed.has(input)) new RegExp(input);",
    'CWE-1333'
  ),
  bad('unrecognized has method', 'if (options.has(input)) new RegExp(input);', 'CWE-1333'),
  bad(
    'allowlist on another value',
    "const allowed = new Set(['alpha']); if (allowed.has(other)) new RegExp(input);",
    'CWE-1333'
  ),
  bad(
    'allowlist nonterminating rejection',
    "const allowed = new Set(['alpha']); if (!allowed.has(input)) console.log('bad'); new RegExp(input);",
    'CWE-1333'
  ),
  bad(
    'post-allowlist reassignment',
    "const allowed = new Set(['alpha']); if (!allowed.has(input)) return; input = req.query.q; new RegExp(input);",
    'CWE-1333'
  ),
  good('strict equality OR allowlist', "if (input === 'alpha' || input === 'beta') new RegExp(input);"),
  bad('loose equality is insufficient', "if (input == 'alpha') new RegExp(input);", 'CWE-1333'),
  good('strict inequality rejection', "if (input !== 'alpha') return; new RegExp(input);"),
  good(
    'strict switch with rejecting default',
    "switch (input) { case 'alpha': case 'beta': break; default: return; } new RegExp(input);"
  ),
  bad('switch without default', "switch (input) { case 'alpha': break; } new RegExp(input);", 'CWE-1333'),
  bad(
    'switch accepts unknown default',
    "switch (input) { case 'alpha': break; default: break; } new RegExp(input);",
    'CWE-1333'
  ),
  bad(
    'switch reassignment',
    "switch (input) { case 'alpha': input = req.query.q; break; default: return; } new RegExp(input);",
    'CWE-1333'
  ),
  bad(
    'branch may overwrite escaped value',
    'let pattern = escapeStringRegexp(input); if (req.query.raw) pattern = req.query.q; new RegExp(pattern);',
    'CWE-1333'
  ),
  good(
    'both branches escape',
    'let pattern; if (req.query.kind) pattern = _.escapeRegExp(input); else pattern = escapeStringRegexp(input); new RegExp(pattern);'
  ),
  good('conditional finite values', "new RegExp(req.query.kind ? 'alpha' : 'beta');"),
  bad('conditional raw alternative', "new RegExp(req.query.kind ? 'alpha' : input);", 'CWE-1333'),
  good('guarded short circuit', "const allowed = new Set(['alpha']); allowed.has(input) && new RegExp(input);"),
  bad(
    'loop-carried reassignment',
    'let pattern = escapeStringRegexp(input); while (req.query.more) { new RegExp(pattern); pattern = input; }',
    'CWE-1333'
  ),
  good(
    'block shadow leaves outer escaped value intact',
    'const pattern = escapeStringRegexp(input); { const pattern = input; } new RegExp(pattern);'
  ),
  bad(
    'block local untrusted value',
    'const pattern = escapeStringRegexp(input); { const pattern = input; new RegExp(pattern); }',
    'CWE-1333'
  ),
  bad('destructured request input', 'const {body: payload} = req; serialize.unserialize(payload);', 'CWE-502'),
  bad('array destructuring propagation', 'const [payload] = [input]; new RegExp(payload);', 'CWE-1333'),
  good('safe parser same method name', 'const parser = {parse(value) { return value; }}; parser.parse(input);'),
]

describe('JS/TS deserialization, XXE and RegExp guard AST analysis', () => {
  for (const extension of ['js', 'ts'])
    for (const test of CASES) {
      it(`${extension}: ${test.name}`, () => {
        const parameters =
          extension === 'ts' ? 'input: string, req: any, options: any, other: string' : 'input, req, options, other'
        const source = `${PRELUDE}\nfunction handle(${parameters}) {\n${test.body}\n}`
        const result = analyzeGuardSource(source, `fixture.${extension}`)
        assert.deepStrictEqual(
          result.findings.map((finding) => finding.cwe),
          test.expected,
          result.findings.map((finding) => `${finding.call}: ${finding.reason}`).join('\n')
        )
        for (const finding of result.findings) {
          assert.ok(finding.node.getText(result.file).length > 0)
          assert.ok(finding.source.getText(result.file).length > 0)
        }
      })
    }

  it('recognizes the exact standard regex escape character class', () => {
    assert.ok(isCompleteRegexEscape('[.*+?^${}()|[\\]\\\\]', 'g'))
    assert.ok(!isCompleteRegexEscape('\\*', 'g'))
    assert.ok(!isCompleteRegexEscape('[.*+?^${}()|[\\]\\\\]', ''))
    assert.ok(!isCompleteRegexEscape('[^.*+?^${}()|[\\]\\\\]', 'g'))
    assert.ok(!isCompleteRegexEscape('[a-z]', 'g'))
  })

  it('does not trust wrong replacements, missing global flags, or negated classes', () => {
    for (const body of [INLINE_ESCAPE.replace("'\\\\$&'", "'$&'"), INLINE_ESCAPE.replace('/g,', '/,')]) {
      assert.strictEqual(analyzeGuardSource(`function handle(input) { new RegExp(${body}); }`).findings.length, 1, body)
    }
  })

  it('recognizes ESM imports, renamed imports and TypeScript wrappers', () => {
    const source = `import {unserialize as decode} from 'node-serialize'; import yaml from 'js-yaml'; import {escapeRegExp as escape} from 'lodash'; function handle(input: string) { decode(input!); yaml.load(input as string); new RegExp(escape(input)); }`
    assert.deepStrictEqual(
      analyzeGuardSource(source, 'fixture.ts').findings.map((finding) => finding.cwe),
      ['CWE-502', 'CWE-502']
    )
  })

  it('uses an imported helper before its textual import declaration', () => {
    const source = `function handle(input) { new RegExp(escape(input)); } import escape from 'escape-string-regexp';`
    assert.deepStrictEqual(analyzeGuardSource(source).findings, [])
  })

  it('has no ten-result cap', () => {
    const source = `function handle(req) { ${Array.from({ length: 32 }, (_, index) => `new RegExp(req.query.q${index});`).join('\n')} }`
    assert.strictEqual(analyzeGuardSource(source).findings.length, 32)
  })

  it('matches the built-in fallback byte-for-byte as parsed JSON', () => {
    assert.deepStrictEqual(JSON.parse(fs.readFileSync(RULE_PATH, 'utf8')), DEFAULT_RULE_CONFIG)
  })

  it('honors custom sink selection and source policy', () => {
    const source = 'function handle(input) { new RegExp(input); yaml.load(input); }'
    const config = DEFAULT_RULE_CONFIG[0].deserXxeGuard
    assert.deepStrictEqual(
      analyzeGuardSource(source, 'fixture.js', {
        ...config,
        sinks: config.sinks.filter((sink) => sink.kind === 'yaml'),
      }).findings.map((finding) => finding.cwe),
      ['CWE-502']
    )
    assert.deepStrictEqual(analyzeGuardSource(source, 'fixture.js', { ...config, taintParameters: false }).findings, [])
  })

  it('registers immediately after the antql_hasproperty entry and remains opt-in', () => {
    const raw = fs.readFileSync(path.join(ROOT, 'resource/checker/checker-config.json'), 'utf8')
    const entries = JSON.parse(raw)
    const anchor = entries.findIndex((entry: { checkerId: string }) => entry.checkerId === 'antql_hasproperty')
    assert.strictEqual(entries[anchor + 1].checkerId, CHECKER_ID)
    assert.strictEqual(entries.filter((entry: { checkerId: string }) => entry.checkerId === CHECKER_ID).length, 1)
    assert.match(
      raw,
      /"checkerId": "antql_hasproperty",\r?\n    "checkerPath": "checker\/antql\/rules\/antql-hasproperty.ts",\r?\n    "description": "antql_hasproperty"\r?\n  },\r?\n  {\r?\n    "checkerId": "taint_flow_js_deser_xxe_guard"/
    )
    assert.ok(
      !fs.readFileSync(path.join(ROOT, 'resource/checker/checker-pack-config.json'), 'utf8').includes(CHECKER_ID)
    )
  })
})

describe('JavaScriptAnalyzer CLI SARIF fallback / explicit rule parity', function () {
  this.timeout(240000)

  for (const extension of ['js', 'ts'])
    it(`${extension}: exact SARIF 2.1.0 parity, sink coordinates, all CWEs and safe/bypass cases`, () => {
      const artifactRoot = path.join(ROOT, 'logs/pr54-validation-artifacts')
      fs.mkdirSync(artifactRoot, { recursive: true })
      const suite = fs.mkdtempSync(path.join(artifactRoot, `cli-${extension}-`))
      const project = path.join(suite, 'source')
      fs.mkdirSync(project)
      const filename = path.join(project, `fixture.${extension}`)
      const cases = CASES.filter(
        (test) => !['shadowed eval', 'shadowed RegExp is not native sink', 'imported helper'].includes(test.name)
      )
      const lines = PRELUDE.trim().split('\n')
      const expected: { line: number; cwe: Cwe }[] = []
      // Separate functions ensure an early rejection in one case cannot hide another.
      cases.forEach((test, index) => {
        const parameters =
          extension === 'ts' ? 'input: string, req: any, options: any, other: string' : 'input, req, options, other'
        lines.push(`function case${index}(${parameters}) {`)
        const line = lines.length + 1
        lines.push(test.body)
        for (const cwe of test.expected) expected.push({ line, cwe })
        lines.push('}')
      })
      fs.writeFileSync(filename, lines.join('\n') + '\n')
      const run = (mode: 'fallback' | 'explicit') => {
        const report = path.join(suite, mode)
        const args = [
          '-r',
          'tsx/cjs',
          path.join(ROOT, 'src/main.ts'),
          '--sourcePath',
          project,
          '--language',
          extension === 'ts' ? 'typescript' : 'javascript',
          '--analyzer',
          'JavaScriptAnalyzer',
          '--checkerIds',
          CHECKER_ID,
          '--report',
          report,
          '--intermediate-dir',
          path.join(report, 'ast'),
          '--workerCount',
          '1',
        ]
        if (mode === 'explicit') args.push('--ruleConfigFile', RULE_PATH)
        const child = spawnSync(process.execPath, args, {
          cwd: ROOT,
          encoding: 'utf8',
          timeout: 110000,
          maxBuffer: 16 * 1024 * 1024,
          windowsHide: true,
        })
        fs.writeFileSync(path.join(suite, `${mode}.stdout.log`), child.stdout ?? '')
        fs.writeFileSync(path.join(suite, `${mode}.stderr.log`), child.stderr ?? '')
        assert.ifError(child.error)
        assert.strictEqual(child.status, 0, `${mode}: ${child.stdout}\n${child.stderr}`)
        const reportPath = path.join(report, 'report.sarif')
        assert.ok(fs.existsSync(reportPath), `${mode} produced no SARIF; see ${suite}`)
        return JSON.parse(fs.readFileSync(reportPath, 'utf8'))
      }
      const fallback = run('fallback')
      const explicit = run('explicit')
      assert.deepStrictEqual(explicit, fallback, 'The complete SARIF documents must be identical')
      assert.strictEqual(fallback.version, '2.1.0')
      const results = fallback.runs[0].results
      assert.ok(results.length > 10)
      assert.deepStrictEqual(
        results.map((result: any) => ({
          line: result.locations[0].physicalLocation.region.startLine,
          cwe: result.sinkInfo.cwe,
        })),
        expected
      )
      assert.deepStrictEqual([...new Set(results.map((result: any) => result.sinkInfo.cwe))].sort(), [
        'CWE-1333',
        'CWE-502',
        'CWE-611',
      ])
      for (const result of results) {
        assert.strictEqual(result.sinkInfo.checkerId, CHECKER_ID)
        const location = result.locations[0].physicalLocation
        assert.ok(location.artifactLocation.uri.endsWith(`/fixture.${extension}`))
        assert.ok(location.region.startColumn > 0)
        const trace = result.codeFlows[0].threadFlows[0].locations
        assert.strictEqual(trace.length, 2)
        assert.ok(trace.every((step: any) => step.location.physicalLocation.region.startLine > 0))
      }
    })
})
