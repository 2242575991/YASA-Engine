import { describe, it, before } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { analyzeGuards } from '../../src/checker/taint/js/js-ssti-redirect-guards'

const Checker = require('../../src/checker/taint/js/js-ssti-redirect-guard-checker')
const { DEFAULT_RULE_CONFIG, CHECKER_ID } = Checker
const root = path.resolve(__dirname, '../..')
const example = 'resource/example-rule-config/rule_config_js_ssti_redirect_guard.json'
const rules = DEFAULT_RULE_CONFIG[0]
const relativeGuard = String.raw`target.startsWith('/') && !target.startsWith('//') && !target.includes('\\') && !target.includes('\r') && !target.includes('\n')`
const originGuard = `const u = new URL(target, 'https://app.example.com'); if (u.origin !== 'https://app.example.com') return;`
const hostGuard = `const u = new URL(target, 'https://app.example.com'); const hosts = new Set(['app.example.com']); if (!hosts.has(u.hostname) || u.protocol !== 'https:') return;`

interface Sample {
  name: string
  code: string
  expected: string[]
}

const samples: Sample[] = []
const sample = (name: string, code: string, ...expected: string[]) => samples.push({ name, code, expected })
for (const rule of rules.sinks.FuncCallTaintSink) {
  const args = rule.guard === 'header' ? `'Location', req.query.value` : 'req.query.value'
  sample(`sink_${rule.fsig.replace(/\W/g, '_')}`, `${rule.fsig}(${args});`, rule.attribute)
}
sample('new_Function', 'new Function(req.body.code);', 'CWE-94')
sample('Function_parameter', `new Function(req.query.parameter, 'return 1');`, 'CWE-94')
sample('template_concatenation', `const name = req.query.name; ejs.render('<h1>' + name + '</h1>');`, 'CWE-1336')
sample('template_interpolation', 'const name = req.query.name; pug.render(`p ${name}`);', 'CWE-1336')
sample('template_nested_locals', `ejs.render('<p><%= name %></p>', { name: req.query.name });`)
sample('nunjucks_locals', `const name = req.query.name; nunjucks.renderString('Hello {{ name }}', { name });`)
sample('vm_context_only', `vm.runInNewContext('answer', { answer: req.query.value });`)
sample('literal_template', `const tpl = '<p>fixed</p>'; handlebars.compile(tpl);`)
sample(
  'template_Set',
  `const tpl = req.query.tpl; const allowed = new Set(['<p>one</p>', '<p>two</p>']); if (!allowed.has(tpl)) return; ejs.render(tpl);`
)
sample(
  'template_Array',
  `const tpl = req.query.tpl; if (['hello', 'world'].includes(tpl)) { handlebars.compile(tpl); }`
)
sample(
  'template_Object',
  `const tpl = req.query.tpl; const allowed = { hello: true, world: true }; if (!Object.hasOwn(allowed, tpl)) throw new Error(); ejs.render(tpl);`
)
sample(
  'template_Object_method',
  `const tpl = req.query.tpl; const allowed = { hello: 'yes', world: 'yes' }; if (!allowed.hasOwnProperty(tpl)) return; pug.render(tpl);`
)
sample(
  'template_switch',
  `const tpl = req.query.tpl; switch (tpl) { case 'hello': case 'world': break; default: return; } ejs.render(tpl);`
)
sample('template_table', `const table = { hello: '<p>hello</p>' }; ejs.render(table[req.query.tpl]);`)
sample('relative_early_return', `const target = req.query.next; if (!(${relativeGuard})) return; res.redirect(target);`)
sample('relative_positive', `const target = req.query.next; if (${relativeGuard}) { ctx.redirect(target); }`)
sample(
  'relative_throw',
  `const target = req.query.next; if (!(${relativeGuard})) throw new Error(); reply.redirect(target);`
)
sample(
  'relative_regex_strict',
  String.raw`const target = req.query.next; if (!/^\/(?!\/)[a-zA-Z0-9._/-]*$(?![\s\S])/.test(target)) return; res.redirect(target);`
)
sample(
  'relative_regex_spec_conflict',
  String.raw`const target = req.query.next; if (!/^\/[a-zA-Z0-9._/-]*$/.test(target)) return; res.redirect(target);`,
  'CWE-601'
)
sample(
  'relative_regex_stateful',
  String.raw`const target = req.query.next; if (!/^\/(?!\/)[a-zA-Z0-9._/-]*$(?![\s\S])/g.test(target)) return; res.redirect(target);`,
  'CWE-601'
)
sample('url_origin', `const target = req.query.next; ${originGuard} res.redirect(target);`)
sample('url_origin_href', `const target = req.query.next; ${originGuard} res.redirect(u.href);`)
sample('url_hostname_Set', `const target = req.query.next; ${hostGuard} res.redirect(target);`)
sample(
  'url_hostname_Array_protocol_Array',
  `const target = req.query.next; const u = new URL(target, 'https://app.example.com'); if (!['app.example.com'].includes(u.hostname) || !['http:', 'https:'].includes(u.protocol)) return; reply.redirect(u.href);`
)
sample(
  'url_hostname_positive',
  `const target = req.query.next; const u = new URL(target, 'https://app.example.com'); if (['app.example.com'].includes(u.hostname) && u.protocol === 'https:') res.redirect(target);`
)
sample(
  'route_Object',
  `const routes = { home: '/', help: '/help' }; const target = routes[req.query.page] || '/'; res.redirect(target);`
)
sample(
  'route_Map',
  `const routes = new Map([['home', '/'], ['help', '/help']]); res.redirect(routes.get(req.query.page) || '/');`
)
sample('route_Array', `const routes = ['/', '/help']; res.redirect(routes[req.query.page]);`)
sample(
  'route_switch',
  `let target; switch (req.query.page) { case 'help': target = '/help'; break; default: target = '/'; } res.redirect(target);`
)
sample(
  'route_Set_guard',
  `const target = req.query.next; const routes = new Set(['/', '/help']); if (!routes.has(target)) return; res.redirect(target);`
)
sample(
  'header_non_location',
  `res.setHeader('X-Trace-Id', req.query.value); res.header('Content-Type', req.query.type);`
)
sample('header_case', `res.setHeader('lOcAtIoN', req.query.next);`, 'CWE-601')
sample('header_dynamic', `res.header(req.query.header, req.query.next);`, 'CWE-601')
sample('redirect_status_first', `res.redirect(302, req.query.next);`, 'CWE-601')
sample('redirect_status_last', `reply.redirect(req.query.next, 302);`, 'CWE-601')
sample(
  'naive_slash',
  `const target = req.query.next; if (!target.startsWith('/')) return; res.redirect(target);`,
  'CWE-601'
)
sample(
  'naive_https_prefix',
  `const target = req.query.next; if (!target.startsWith('https://trusted.com')) return; res.redirect(target);`,
  'CWE-601'
)
sample(
  'substring_host',
  `const target = req.query.next; if (!target.includes('trusted.com')) return; res.redirect(target);`,
  'CWE-601'
)
sample(
  'unanchored_host_regex',
  String.raw`const target = req.query.next; if (!/trusted\.com/.test(target)) return; res.redirect(target);`,
  'CWE-601'
)
sample(
  'hostname_without_protocol',
  `const target = req.query.next; const u = new URL(target, 'https://app.example.com'); if (!['app.example.com'].includes(u.hostname)) return; res.redirect(target);`,
  'CWE-601'
)
sample(
  'protocol_without_hostname',
  `const target = req.query.next; const u = new URL(target, 'https://app.example.com'); if (u.protocol !== 'https:') return; res.redirect(target);`,
  'CWE-601'
)
sample(
  'origin_unsafe_scheme',
  `const target = req.query.next; const u = new URL(target, 'https://app.example.com'); if (u.origin !== 'null') return; res.redirect(target);`,
  'CWE-601'
)
sample(
  'missing_early_exit',
  `const target = req.query.next; if (!(${relativeGuard})) { console.log(target); } res.redirect(target);`,
  'CWE-601'
)
sample(
  'unknown_predicate',
  `const target = req.query.next; if (!isSafe(target)) return; res.redirect(target);`,
  'CWE-601'
)
sample(
  'post_guard_reassignment',
  `let target = req.query.next; ${originGuard} target = req.body.next; res.redirect(target);`,
  'CWE-601'
)
sample(
  'post_guard_concatenation',
  `const target = req.query.next; ${originGuard} res.redirect(target + req.query.suffix);`,
  'CWE-601'
)
sample(
  'post_guard_template_reassignment',
  `let tpl = req.query.tpl; if (!['hello'].includes(tpl)) return; tpl = req.body.tpl; ejs.render(tpl);`,
  'CWE-1336'
)
sample(
  'post_guard_property_write',
  `let target = req.query.next; ${originGuard} req.query.next = req.body.next; res.redirect(req.query.next);`,
  'CWE-601'
)
sample('wrong_value_guarded', `const target = req.query.next; ${originGuard} res.redirect(req.body.next);`, 'CWE-601')
sample(
  'hostname_protocol_disjunction',
  `const target = req.query.next; const u = new URL(target, 'https://app.example.com'); if (['app.example.com'].includes(u.hostname) || u.protocol === 'https:') res.redirect(target);`,
  'CWE-601'
)
sample(
  'loose_origin_equality',
  `const target = req.query.next; const u = new URL(target, 'https://app.example.com'); if (u.origin == 'https://app.example.com') res.redirect(target);`,
  'CWE-601'
)
sample(
  'fake_URL',
  `const URL = factory; const target = req.query.next; ${originGuard} res.redirect(target);`,
  'CWE-601'
)
sample(
  'url_mutated_before_guard',
  `const target = req.query.next; const u = new URL(target, 'https://app.example.com'); u.hostname = 'app.example.com'; if (u.origin !== 'https://app.example.com') return; res.redirect(target);`,
  'CWE-601'
)
sample(
  'url_mutated_after_guard',
  `const target = req.query.next; ${originGuard} u.href = req.body.next; res.redirect(u.href);`,
  'CWE-601'
)
sample(
  'allowlist_mutation',
  `const tpl = req.query.tpl; const allowed = new Set(['hello']); allowed.add(req.body.tpl); if (!allowed.has(tpl)) return; ejs.render(tpl);`,
  'CWE-1336'
)
sample(
  'allowlist_alias_mutation',
  `const tpl = req.query.tpl; const allowed = ['hello']; const alias = allowed; alias.push(req.body.tpl); if (!allowed.includes(tpl)) return; ejs.render(tpl);`,
  'CWE-1336'
)
sample(
  'allowlist_escaped',
  `const tpl = req.query.tpl; const allowed = ['hello']; mutate(allowed); if (!allowed.includes(tpl)) return; ejs.render(tpl);`,
  'CWE-1336'
)
sample(
  'route_mutation',
  `const routes = { home: '/' }; routes.home = req.query.next; res.redirect(routes[req.query.key]);`,
  'CWE-601'
)
sample('tainted_route_value', `const routes = { home: req.query.next }; res.redirect(routes.home);`, 'CWE-601')
sample(
  'guard_only_one_branch',
  `const target = req.query.next; if (req.query.flag) { if (!(${relativeGuard})) return; } res.redirect(target);`,
  'CWE-601'
)
sample(
  'guard_wrong_polarity',
  `const target = req.query.next; if (${relativeGuard}) return; res.redirect(target);`,
  'CWE-601'
)
sample(
  'guard_else_exit',
  `const target = req.query.next; if (${relativeGuard}) { console.log('safe'); } else { return; } res.redirect(target);`
)
sample('safe_alias', `const target = req.query.next; const alias = target; ${originGuard} res.redirect(alias);`)
sample(
  'changed_alias',
  `const target = req.query.next; let alias = target; ${originGuard} alias = req.body.next; res.redirect(alias);`,
  'CWE-601'
)
sample(
  'shadowed_guard',
  `const target = req.query.next; { const target = '/'; if (target.startsWith('/')) console.log('safe'); } res.redirect(target);`,
  'CWE-601'
)
sample('safe_assignment_overwrite', `let target = req.query.next; target = '/'; res.redirect(target);`)
sample('return_before_sink', `return; res.redirect(req.query.next);`)
sample('callback_sink', `app.get('/', (req, res) => res.redirect(req.query.next));`, 'CWE-601')
sample('source_destructure', `const { next } = req.query; res.redirect(next);`, 'CWE-601')
sample('source_alias', `const input = req.query; res.redirect(input.next);`, 'CWE-601')
sample('ctx_source', `ctx.redirect(ctx.request.body.next);`, 'CWE-601')
sample('request_source', `reply.redirect(request.query.next);`, 'CWE-601')
sample(
  'template_after_allowlist_concat',
  `const tpl = req.query.tpl; if (!['hello'].includes(tpl)) return; ejs.render(tpl + req.body.part);`,
  'CWE-1336'
)
sample(
  'switch_no_default',
  `const tpl = req.query.tpl; switch (tpl) { case 'hello': break; } ejs.render(tpl);`,
  'CWE-1336'
)
sample(
  'switch_fallthrough',
  `let target = req.query.next; switch (req.query.page) { case 'home': target = '/'; default: target = req.body.next; } res.redirect(target);`,
  'CWE-601'
)
sample(
  'loop_reassignment',
  `let target = req.query.next; ${originGuard} while (req.query.more) { res.redirect(target); target = req.body.next; }`,
  'CWE-601'
)
sample(
  'mutated_route_literal_key',
  `const routes = { home: '/' }; routes.home = req.query.next; res.redirect(routes.home);`,
  'CWE-601'
)
sample(
  'mutated_Map_literal_key',
  `const routes = new Map([['home', '/']]); routes.set('home', req.query.next); res.redirect(routes.get('home'));`,
  'CWE-601'
)
sample(
  'mutated_URL_constant_input',
  `const u = new URL('/', 'https://app.example.com'); u.href = req.query.next; res.redirect(u.href);`,
  'CWE-601'
)
sample(
  'member_alias_write',
  `const routes = { home: '/' }; const alias = routes; alias.home = req.query.next; res.redirect(routes.home);`,
  'CWE-601'
)
sample('string_method_propagation', `const target = req.query.next.trim(); res.redirect(target);`, 'CWE-601')
sample(
  'object_prototype_hasOwn',
  `const tpl = req.query.tpl; const allowed = { hello: true }; if (!Object.prototype.hasOwnProperty.call(allowed, tpl)) return; ejs.render(tpl);`
)
sample(
  'unknown_template_allowlist',
  `const tpl = req.query.tpl; const allowed = [req.body.allowed]; if (!allowed.includes(tpl)) return; ejs.render(tpl);`,
  'CWE-1336'
)
sample(
  'incomplete_slash_guard',
  `const target = req.query.next; if (!target.startsWith('/') || target.startsWith('//')) return; res.redirect(target);`,
  'CWE-601'
)
sample('literal_header_alias', `const header = 'location'; res.header(header, req.query.next);`, 'CWE-601')
sample('constant_non_location_alias', `const header = 'Content-Type'; res.header(header, req.query.next);`)
sample('require_library_alias', `const templates = require('ejs'); templates.render(req.query.tpl);`, 'CWE-1336')
sample(
  'require_destructure_alias',
  `const { compile: build } = require('handlebars'); build(req.query.tpl);`,
  'CWE-1336'
)
sample('require_vm_alias', `const sandbox = require('node:vm'); sandbox.runInNewContext(req.body.code);`, 'CWE-94')
sample(
  'template_unsafe_object_key',
  `const tpl = req.query.tpl; const allowed = { hasOwnProperty: req.body.fake }; if (!allowed.hasOwnProperty(tpl)) return; ejs.render(tpl);`,
  'CWE-1336'
)

sample(
  'shadowed_URL_declaration',
  `function URL() { return {}; } const target = req.query.next; ${originGuard} res.redirect(target);`,
  'CWE-601'
)
sample(
  'shadowed_Set_declaration',
  `function Set() { return {}; } const tpl = req.query.tpl; const allowed = new Set(['hello']); if (!allowed.has(tpl)) return; ejs.render(tpl);`,
  'CWE-1336'
)

function wrapped(code: string, typescript = false, name = 'scan'): string {
  const parameters = typescript
    ? 'req: any, res: any, ctx: any, reply: any, request: any'
    : 'req, res, ctx, reply, request'
  return `function ${name}(${parameters}) {\n${code}\n}\n`
}

describe('JS/TS SSTI and redirect guard AST semantics', () => {
  for (const { name, code, expected } of samples) {
    it(name, () => {
      const actual = analyzeGuards(wrapped(code), rules)
        .map((finding) => finding.rule.attribute)
        .sort()
      assert.deepStrictEqual(actual, [...expected].sort())
    })
  }

  it('parses TypeScript annotations, assertions and non-null expressions', () => {
    const code = `const target: string = req.query.next as string; res.redirect(target!);`
    assert.strictEqual(analyzeGuards(wrapped(code, true), rules).length, 1)
  })

  it('supports stable module-level Set allowlists', () => {
    assert.strictEqual(
      analyzeGuards(
        `const allowed = new Set(['hello']); ${wrapped('const tpl = req.query.tpl; if (!allowed.has(tpl)) return; ejs.render(tpl);')}`,
        rules
      ).length,
      0
    )
  })

  it('rejects module-level allowlists with later writes or alias escapes', () => {
    const body = wrapped('const tpl = req.query.tpl; if (!allowed.has(tpl)) return; ejs.render(tpl);')
    assert.strictEqual(
      analyzeGuards(`const allowed = new Set(['hello']); ${body} allowed.add(req.body.tpl);`, rules).length,
      1
    )
    assert.strictEqual(
      analyzeGuards(`const allowed = new Set(['hello']); const alias = allowed; ${body} mutate(alias);`, rules).length,
      1
    )
  })

  it('supports named imports and node: module namespace imports', () => {
    assert.strictEqual(
      analyzeGuards(`import { compile as build } from 'handlebars'; ${wrapped('build(req.query.tpl);')}`, rules).length,
      1
    )
    assert.strictEqual(
      analyzeGuards(`import * as sandbox from 'node:vm'; ${wrapped('sandbox.runInContext(req.body.code);')}`, rules)
        .length,
      1
    )
  })

  it('matches the fallback and example rule objects exactly', () => {
    assert.deepStrictEqual(DEFAULT_RULE_CONFIG, JSON.parse(fs.readFileSync(path.join(root, example), 'utf8')))
  })

  it('uses the mandatory registration anchor and remains opt-in', () => {
    const configText = fs.readFileSync(path.join(root, 'resource/checker/checker-config.json'), 'utf8')
    const configs = JSON.parse(configText)
    const index = configs.findIndex((entry: any) => entry.checkerId === CHECKER_ID)
    assert.strictEqual(index, configs.findIndex((entry: any) => entry.checkerId === 'antql_getbaseclass') + 1)
    assert.strictEqual(configs.filter((entry: any) => entry.checkerId === CHECKER_ID).length, 1)
    assert.strictEqual(configs[index].checkerPath, 'checker/taint/js/js-ssti-redirect-guard-checker.ts')
    assert.ok(
      !fs.readFileSync(path.join(root, 'resource/checker/checker-pack-config.json'), 'utf8').includes(CHECKER_ID)
    )
  })

  it('honors explicit source and sink rule customization', () => {
    const custom = {
      sources: { TaintSource: [{ path: 'input.value' }] },
      sinks: { FuncCallTaintSink: [rules.sinks.FuncCallTaintSink[0]] },
    }
    assert.strictEqual(analyzeGuards('ejs.render(input.value); res.redirect(req.query.next);', custom).length, 1)
    assert.strictEqual(analyzeGuards('ejs.render(req.query.tpl);', custom).length, 0)
  })
})

describe('real JavaScriptAnalyzer CLI and SARIF 2.1.0', function () {
  this.timeout(240_000)
  const artifacts = path.join(root, 'logs/pr48-validation-artifacts/e2e')
  const sourceDir = path.join(artifacts, 'sources')
  const reports = new Map<string, any>()
  const sampleLines = new Map<number, Sample>()

  before(() => {
    fs.mkdirSync(sourceDir, { recursive: true })
    for (const extension of ['js', 'ts']) {
      let code = ''
      for (const item of samples) {
        sampleLines.set(code.split('\n').length + 1, item)
        code += wrapped(item.code, extension === 'ts', `case_${item.name}`)
      }
      fs.writeFileSync(path.join(sourceDir, `fixtures.${extension}`), code)
      for (const configured of [false, true]) {
        const key = `${extension}-${configured ? 'configured' : 'fallback'}`
        const reportDir = path.join(artifacts, key)
        const args = [
          '--require',
          'tsx/cjs',
          'src/main.ts',
          '--sourcePath',
          path.join(sourceDir, `fixtures.${extension}`),
          '--checkerIds',
          CHECKER_ID,
          '--report',
          reportDir,
        ]
        if (extension === 'ts') args.push('--analyzer', 'JavaScriptAnalyzer')
        if (configured) args.push('--ruleConfigFile', example)
        const result = spawnSync(process.execPath, args, {
          cwd: root,
          encoding: 'utf8',
          timeout: 90_000,
          maxBuffer: 16 * 1024 * 1024,
        })
        fs.writeFileSync(path.join(artifacts, `${key}.log`), `${result.stdout || ''}\n${result.stderr || ''}`)
        assert.ifError(result.error)
        assert.strictEqual(result.status, 0, `${key}: see ${path.join(artifacts, `${key}.log`)}`)
        const sarifFile = path.join(reportDir, 'report.sarif')
        assert.ok(fs.existsSync(sarifFile), `${key}: missing SARIF; see validation log`)
        reports.set(key, JSON.parse(fs.readFileSync(sarifFile, 'utf8')))
      }
    }
  })

  for (const extension of ['js', 'ts']) {
    it(`${extension}: exact SARIF parity between fallback and --ruleConfigFile`, () => {
      assert.deepStrictEqual(reports.get(`${extension}-fallback`), reports.get(`${extension}-configured`))
    })

    it(`${extension}: every sink, safe guard and broken guard has the expected SARIF result`, () => {
      const sarif = reports.get(`${extension}-fallback`)
      assert.strictEqual(sarif.version, '2.1.0')
      assert.strictEqual(sarif.runs.length, 1)
      const actual = new Map<string, string[]>()
      for (const result of sarif.runs[0].results) {
        const location = result.locations[0].physicalLocation
        const item = sampleLines.get(location.region.startLine)
        assert.ok(item, `unexpected sink line ${location.region.startLine}`)
        assert.ok(location.artifactLocation.uri.endsWith(`fixtures.${extension}`))
        assert.strictEqual(result.level, 'error')
        assert.ok(result.message.text.includes(result.sinkInfo.sinkAttribute[0]))
        const trace = result.codeFlows[0].threadFlows[0].locations
        assert.strictEqual(trace.length, 2)
        assert.ok(trace.every((step: any) => step.location.physicalLocation.region.startLine > 0))
        const attributes = actual.get(item!.name) || []
        attributes.push(...result.sinkInfo.sinkAttribute)
        actual.set(item!.name, attributes)
      }
      for (const item of samples)
        assert.deepStrictEqual((actual.get(item.name) || []).sort(), [...item.expected].sort(), item.name)
      assert.deepStrictEqual([...new Set([...actual.values()].flat())].sort(), ['CWE-1336', 'CWE-601', 'CWE-94'])
    })
  }
})
