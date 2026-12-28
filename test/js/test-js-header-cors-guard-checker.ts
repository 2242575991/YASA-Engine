import assert from 'assert'
import fs from 'fs'
import path from 'path'
import { execFileSync } from 'child_process'
import { describe, it } from 'mocha'
import { scanHeaderCors } from '../../src/checker/taint/js/js-header-cors-guard-checker'
import {
  DEFAULT_HEADER_CORS_RULE,
  HEADER_CORS_CHECKER_ID,
  headerCorsOptions,
} from '../../src/checker/taint/js/js-header-cors-guards'

const root = path.resolve(__dirname, '../..')
const artifacts = path.join(root, 'logs/pr60-validation-artifacts')
const ruleFile = path.join(root, 'resource/example-rule-config/rule_config_js_header_cors_guard.json')

function findings(body: string, extension = 'js') {
  const parameters = extension === 'ts' ? 'req: any, res: any, ctx: any, reply: any' : 'req, res, ctx, reply'
  return scanHeaderCors(`function handler(${parameters}) {\n${body}\n}`, `case.${extension}`)
}

function counts(body: string) {
  return findings(body)
    .map((finding) => finding.subtype)
    .sort()
}

describe(HEADER_CORS_CHECKER_ID, () => {
  it('keeps the built-in fallback identical to the shipped rule', () => {
    assert.deepStrictEqual(JSON.parse(fs.readFileSync(ruleFile, 'utf8')), [DEFAULT_HEADER_CORS_RULE])
    const registry = JSON.parse(fs.readFileSync(path.join(root, 'resource/checker/checker-config.json'), 'utf8'))
    assert.strictEqual(
      registry[registry.findIndex((entry: any) => entry.checkerId === 'get_file_ast') + 1].checkerId,
      HEADER_CORS_CHECKER_ID
    )
    const packs = fs.readFileSync(path.join(root, 'resource/checker/checker-pack-config.json'), 'utf8')
    assert.ok(!packs.includes(HEADER_CORS_CHECKER_ID))
  })

  for (const extension of ['js', 'ts']) {
    for (const receiver of ['res.setHeader', 'res.header', 'res.set', 'res.append', 'ctx.set', 'reply.header']) {
      it(`reports a tainted name and value at ${receiver} in ${extension}`, () => {
        assert.deepStrictEqual(
          findings(`${receiver}(req.query.name, 'literal'); ${receiver}('X-Test', req.body.value);`, extension).map(
            (finding) => finding.subtype
          ),
          ['CWE-113', 'CWE-113']
        )
      })
    }
  }

  for (const [name, body] of Object.entries({
    'local aliases': `const response = res; const value = req.query.value; response.header('X-Test', value);`,
    'destructured input': `const { value } = req.query; res.header('X-Test', value);`,
    'computed accesses': `res['header']('X-Test', req['headers']['value']);`,
    'Koa input': `ctx.set('X-Test', ctx.request.query.value);`,
    'request templates': 'res.setHeader("X-Test", `prefix-${req.query.value}`);',
    'nested expressions': `res.header('X-Test', String(req.query.value).trim());`,
    'CR-only stripping': String.raw`res.header('X-Test', req.query.value.replace(/\r/g, ''));`,
    'CRLF-pair-only stripping': String.raw`res.header('X-Test', req.query.value.replace(/\r\n/g, ''));`,
    'CRLF-pair-only rejection': String.raw`const v = req.query.value; if (/\r\n/.test(v)) return; res.header('X-Test', v);`,
    'offset rejection': String.raw`const v = req.query.value; if (v.includes('\r', 1) || v.includes('\n', 1)) return; res.header('X-Test', v);`,
    'non-global replacement': String.raw`res.header('X-Test', req.query.value.replace(/[\r\n]/, ''));`,
    'single string replacement': String.raw`res.header('X-Test', req.query.value.replace('\r', '').replace('\n', ''));`,
    'conditional regexp': String.raw`res.header('X-Test', req.query.value.replace(/[\r\n]evil/g, ''));`,
    'incomplete rejection': String.raw`const v = req.query.value; if (v.includes('\r')) return; res.header('X-Test', v);`,
    'AND rejection': String.raw`const v = req.query.value; if (v.includes('\r') && v.includes('\n')) return; res.header('X-Test', v);`,
    'non-terminal rejection': String.raw`const v = req.query.value; if (/[\r\n]/.test(v)) console.log('bad'); res.header('X-Test', v);`,
    'late guard': String.raw`const v = req.query.value; res.header('X-Test', v); if (/[\r\n]/.test(v)) return;`,
    'reassigned value': String.raw`let v = req.query.value; if (/[\r\n]/.test(v)) return; v = req.body.other; res.header('X-Test', v);`,
    'one guarded branch': String.raw`let v = req.query.value; if (req.query.flag) v = encodeURIComponent(v); res.header('X-Test', v);`,
    'unrelated guard variable': String.raw`const v = req.query.value; if (/[\r\n]/.test(req.query.other)) return; res.header('X-Test', v);`,
    'shadowed sanitizer': `const Number = (x) => x; res.header('X-Test', Number(req.query.value));`,
    'hoisted shadowed sanitizer': `res.header('X-Test', Number(req.query.value)); function Number(x) { return x; }`,
    'new CR after sanitizing': String.raw`res.header('X-Test', encodeURIComponent(req.query.value) + '\r');`,
    'new LF in template': 'res.header("X-Test", `${encodeURIComponent(req.query.value)}\n`);',
    'tainted header object': `res.set({ 'X-Test': req.query.value });`,
    'raw field reassignment': String.raw`if (/[\r\n]/.test(req.query.value)) return; req.query.value = req.body.other; res.header('X-Test', req.query.value);`,
  })) {
    it(`does not suppress ${name}`, () => assert.deepStrictEqual(counts(body), ['CWE-113']))
  }

  for (const [name, body] of Object.entries({
    'constant header': `res.header('X-Test', 'literal');`,
    'non-response receiver': `storage.header('X-Test', req.query.value);`,
    'request-name shadow': `const req = { query: { value: 'literal' } }; res.header('X-Test', req.query.value);`,
    'complete global stripping': String.raw`res.header('X-Test', req.query.value.replace(/[\r\n]/g, ''));`,
    'separate global stripping': String.raw`res.header('X-Test', req.query.value.replace(/\r/g, '').replace(/\n/g, ''));`,
    'replaceAll strings': String.raw`res.header('X-Test', req.query.value.replaceAll('\r', '').replaceAll('\n', ''));`,
    'percent encoding': `res.header('X-Test', encodeURIComponent(req.query.value));`,
    'numeric conversion': `res.header('X-Test', Number(req.query.value)); res.header('X-Other', parseInt(req.query.other, 10));`,
    'OR early rejection': String.raw`const v = req.query.value; if (v.includes('\r') || v.includes('\n')) return; res.header('X-Test', v);`,
    'separate early rejection': String.raw`const v = req.query.value; if (v.includes('\r')) throw Error(); if (v.includes('\n')) return; res.header('X-Test', v);`,
    'regexp rejection': String.raw`const v = req.query.value; if (/[\r\n]/.test(v)) throw Error(); res.header('X-Test', v);`,
    'negative branch': String.raw`const v = req.query.value; if (!/[\r\n]/.test(v)) { res.header('X-Test', v); }`,
    'guarded alias': String.raw`const v = req.query.value; const alias = v; if (/[\r\n]/.test(alias)) return; res.header('X-Test', v);`,
    'separate positive branch checks': String.raw`const v = req.query.value; if (!v.includes('\r') && !v.includes('\n')) res.header('X-Test', v);`,
    'sanitized template': 'res.header("X-Test", `value-${encodeURIComponent(req.query.value)}`);',
    'both branches sanitized': `let v = req.query.value; if (req.query.flag) v = encodeURIComponent(v); else v = Number(v); res.header('X-Test', v);`,
  })) {
    it(`suppresses ${name}`, () => assert.deepStrictEqual(counts(body), []))
  }

  for (const receiver of ['res.cookie', 'reply.setCookie', 'ctx.cookies.set']) {
    for (const options of [`, { secure: false }`, `, { httpOnly: false }`, `, { sameSite: 'none' }`, '']) {
      it(`reports insecure auth cookies at ${receiver}${options}`, () => {
        assert.deepStrictEqual(counts(`${receiver}('auth', 'value'${options});`), ['CWE-614'])
      })
    }
    it(`accepts complete protection at ${receiver}`, () => {
      assert.deepStrictEqual(
        counts(`${receiver}('session', req.body.token, { secure: true, httpOnly: true, sameSite: 'none' });`),
        []
      )
    })
  }

  for (const name of ['auth', 'sess', 'session', 'token', 'jwt', 'sid', 'AUTH_TOKEN', 'connect.sid']) {
    it(`recognizes sensitive cookie ${name}`, () =>
      assert.deepStrictEqual(counts(`res.cookie('${name}', 'v', { secure: true });`), ['CWE-614']))
  }

  for (const [name, body, expected] of [
    ['non-sensitive ordinary cookie', `res.cookie('theme', 'dark');`, []],
    ['non-sensitive explicit insecurity', `res.cookie('theme', 'dark', { httpOnly: false });`, ['CWE-614']],
    ['sameSite without secure', `res.cookie('theme', 'dark', { sameSite: 'None', httpOnly: true });`, ['CWE-614']],
    ['false string flags', `res.cookie('session', 'v', { secure: 'true', httpOnly: 'true' });`, ['CWE-614']],
    [
      'options alias',
      `const opts = { secure: true, httpOnly: true }; const alias = opts; alias.secure = false; res.cookie('session', 'v', opts);`,
      ['CWE-614'],
    ],
    ['safe spread override', `res.cookie('auth', 'v', { ...req.body.options, secure: true, httpOnly: true });`, []],
    [
      'unsafe spread override',
      `res.cookie('auth', 'v', { secure: true, httpOnly: true, ...req.body.options });`,
      ['CWE-614'],
    ],
    [
      'escaped options',
      `const opts = { secure: true, httpOnly: true }; modify(opts); res.cookie('auth', 'v', opts);`,
      ['CWE-614'],
    ],
    ['unrelated cookie method', `store.cookie('auth', 'v', { secure: false });`, []],
  ] as [string, string, string[]][]) {
    it(`handles ${name}`, () => assert.deepStrictEqual(counts(body), expected))
  }

  for (const origin of [`'*'`, 'true']) {
    it(`reports credentialed cors origin ${origin}`, () =>
      assert.deepStrictEqual(counts(`cors({ origin: ${origin}, credentials: true });`), ['CWE-942']))
  }
  const originHeader = `res.setHeader('Access-Control-Allow-Origin', req.headers.origin);`
  const credentialsHeader = `res.setHeader('Access-Control-Allow-Credentials', 'true');`
  const wildHeader = `res.setHeader('Access-Control-Allow-Origin', '*');`

  for (const [name, body, expected] of [
    ['origin before credentials', originHeader + credentialsHeader, ['CWE-113', 'CWE-942']],
    ['credentials before origin', credentialsHeader + originHeader, ['CWE-113', 'CWE-942']],
    ['wildcard pair', wildHeader + credentialsHeader, ['CWE-942']],
    [
      'response alias pair',
      `const alias = res; ${wildHeader} alias.setHeader('Access-Control-Allow-Credentials', 'true');`,
      ['CWE-942'],
    ],
    ['different responses', `${wildHeader} reply.header('Access-Control-Allow-Credentials', 'true');`, []],
    ['different handlers', `function a(req,res) { ${wildHeader} } function b(req,res) { ${credentialsHeader} }`, []],
    ['mutually exclusive settings', `if (req.query.flag) { ${wildHeader} } else { ${credentialsHeader} }`, []],
    ['disabled credentials', `${wildHeader} res.setHeader('Access-Control-Allow-Credentials', 'false');`, []],
    ['public wildcard', `cors({ origin: '*' }); ${wildHeader}`, []],
    ['exact middleware origin', `cors({ origin: 'https://good.example', credentials: true });`, []],
    [
      'overwritten wildcard',
      `${wildHeader} res.setHeader('Access-Control-Allow-Origin', 'https://good.example'); ${credentialsHeader}`,
      [],
    ],
    [
      'suffix pseudo-allowlist',
      `if (req.headers.origin.endsWith('.example')) { ${originHeader} ${credentialsHeader} }`,
      ['CWE-113', 'CWE-942'],
    ],
    [
      'nonconstant allowlist',
      `const allowed = [req.query.origin]; if (allowed.includes(req.headers.origin)) { ${originHeader} ${credentialsHeader} }`,
      ['CWE-113', 'CWE-942'],
    ],
    [
      'mutated allowlist',
      `const allowed = ['https://good.example']; allowed.push(req.query.origin); if (allowed.includes(req.headers.origin)) { ${originHeader} ${credentialsHeader} }`,
      ['CWE-113', 'CWE-942'],
    ],
    [
      'escaped allowlist',
      `const allowed = new Set(['https://good.example']); change(allowed); if (allowed.has(req.headers.origin)) { ${originHeader} ${credentialsHeader} }`,
      ['CWE-113', 'CWE-942'],
    ],
    [
      'wrong allowlist variable',
      `const allowed = ['https://good.example']; if (allowed.includes(req.query.other)) { ${originHeader} ${credentialsHeader} }`,
      ['CWE-113', 'CWE-942'],
    ],
    [
      'reassigned allowlisted Origin',
      `const allowed = ['https://good.example']; let origin = req.headers.origin; if (!allowed.includes(origin)) return; origin = req.body.other; res.setHeader('Access-Control-Allow-Origin', origin); ${credentialsHeader}`,
      ['CWE-113'],
    ],
  ] as [string, string, string[]][]) {
    it(`handles CORS ${name}`, () => assert.deepStrictEqual(counts(body), expected))
  }

  for (const [name, guard] of [
    ['Set early rejection', `const allowed = new Set(['https://good.example']); if (!allowed.has(origin)) return;`],
    [
      'Array early rejection',
      `const allowed = ['https://good.example']; if (!allowed.includes(origin)) throw Error();`,
    ],
    ['exact equality', `if (origin !== 'https://good.example') return;`],
    ['constant alternatives', `if (origin !== 'https://a.example' && origin !== 'https://b.example') return;`],
  ]) {
    it(`suppresses exact ${name}`, () => {
      assert.deepStrictEqual(
        counts(
          `const origin = req.headers.origin; ${guard} res.setHeader('Access-Control-Allow-Origin', origin); ${credentialsHeader}`
        ),
        []
      )
    })
  }

  it('accepts an inline positive array allowlist', () => {
    assert.deepStrictEqual(
      counts(`if (['https://good.example'].includes(req.headers.origin)) { ${originHeader} ${credentialsHeader} }`),
      []
    )
  })

  it('supports an imported cors alias', () => {
    assert.deepStrictEqual(
      scanHeaderCors(`import allowCors from 'cors'; allowCors({ origin: true, credentials: true });`, 'module.ts').map(
        (finding) => finding.subtype
      ),
      ['CWE-942']
    )
  })

  it('keeps more than ten findings, with distinct source/sink coordinates', () => {
    const result = findings(
      Array.from({ length: 64 }, (_, index) => `res.header('X-${index}', req.query.value${index});`).join('\n')
    )
    assert.strictEqual(result.length, 64)
    assert.strictEqual(new Set(result.map((finding) => finding.node._meta.nodehash)).size, 64)
    for (const finding of result) {
      assert.ok(finding.node.loc.start.line >= 2)
      assert.ok(finding.node.loc.start.column > 0)
      assert.ok(finding.trace?.some((item) => item.tag === 'SOURCE: '))
      assert.ok(finding.trace?.some((item) => item.tag === 'SINK: '))
    }
  })

  it('honors configuration switches and validates their types', () => {
    const options = headerCorsOptions({ checkHeaders: false, checkCookies: false, checkCors: false })
    assert.deepStrictEqual(
      scanHeaderCors(
        `res.header('X', req.query.x); res.cookie('auth','v'); cors({origin:true,credentials:true});`,
        'case.js',
        options
      ),
      []
    )
    assert.throws(() => headerCorsOptions({ checkHeaders: 'false' }), /must be a boolean/)
    assert.throws(() => headerCorsOptions({ sanitizers: [false] }), /must be a string array/)
  })
})

describe('JavaScriptAnalyzer CLI header/cookie/CORS SARIF parity', function () {
  this.timeout(240000)

  function cli(
    source: string,
    reportName: string,
    config?: string,
    checker = HEADER_CORS_CHECKER_ID,
    expectEmpty = false
  ) {
    const report = path.join(artifacts, reportName)
    fs.rmSync(report, { recursive: true, force: true })
    const args = [
      '--require',
      'tsx/cjs',
      path.join(root, 'src/main.ts'),
      '--sourcePath',
      source,
      '--analyzer',
      'JavaScriptAnalyzer',
      '--language',
      source.endsWith('.ts') ? 'typescript' : 'javascript',
      '--checkerIds',
      checker,
      '--report',
      report,
      '--incremental',
      'false',
    ]
    if (config) args.push('--ruleConfigFile', config)
    const output = execFileSync(process.execPath, args, {
      cwd: root,
      encoding: 'utf8',
      timeout: 180000,
      maxBuffer: 32 * 1024 * 1024,
    })
    fs.writeFileSync(path.join(artifacts, `${reportName}.log`), output)
    const sarifFile = path.join(report, 'report.sarif')
    if (expectEmpty) {
      assert.match(output, /Findings\s+: 0\b/)
      assert.ok(!fs.existsSync(sarifFile), 'The existing reporter omits SARIF when no taint findings exist')
      return null
    }
    assert.ok(fs.existsSync(sarifFile), `Missing SARIF: ${sarifFile}\n${output}`)
    return JSON.parse(fs.readFileSync(sarifFile, 'utf8'))
  }

  for (const extension of ['js', 'ts']) {
    it(`matches complete fallback/configured SARIF and expected findings in .${extension}`, () => {
      fs.mkdirSync(artifacts, { recursive: true })
      const source = path.join(artifacts, `cli-fixture.${extension}`)
      const parameter = extension === 'ts' ? 'req: any, res: any, ctx: any, reply: any' : 'req, res, ctx, reply'
      const vulnerable = [
        `res.setHeader(req.query.name, 'value');`,
        `res.header('X-Test', req.query.value);`,
        `res.set('X-Test', req.body.value);`,
        `res.append('X-Test', req.params.value);`,
        `ctx.set('X-Test', ctx.query.value);`,
        `reply.header('X-Test', req.headers.value);`,
        `res.cookie('auth', 'value');`,
        `reply.setCookie('theme', 'dark', { secure: false });`,
        `ctx.cookies.set('theme', 'dark', { sameSite: 'none' });`,
        `cors({ origin: '*', credentials: true });`,
        `cors({ origin: true, credentials: true });`,
        `res.setHeader('Access-Control-Allow-Origin', req.headers.origin);`,
        `res.setHeader('Access-Control-Allow-Credentials', 'true');`,
        ...Array.from({ length: 16 }, (_, index) => `res.header('X-Extra-${index}', req.query.extra${index});`),
      ]
      const safe = String.raw`
function safe(${parameter}) {
  res.header('X-Strip', req.query.value.replace(/[\r\n]/g, ''));
  res.header('X-Encode', encodeURIComponent(req.query.value));
  res.header('X-Number', Number(req.query.value));
  res.header('X-Int', parseInt(req.query.value, 10));
  res.cookie('session', req.body.token, { secure: true, httpOnly: true });
  const value = req.query.value;
  if (value.includes('\r') || value.includes('\n')) return;
  res.header('X-Reject', value);
}
function origins(${parameter}) {
  const allowed = new Set(['https://good.example']);
  const origin = req.headers.origin;
  if (!allowed.has(origin)) return;
  res.setHeader('Access-Control-Allow-Origin', origin);
  res.setHeader('Access-Control-Allow-Credentials', 'true');
}
function arrayOrigins(${parameter}) {
  const allowed = ['https://good.example'];
  if (allowed.includes(req.headers.origin)) {
    res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
  }
}`
      fs.writeFileSync(source, `function vulnerable(${parameter}) {\n${vulnerable.join('\n')}\n}\n${safe}\n`)
      const fallback = cli(source, `cli-${extension}-fallback`)
      const configured = cli(source, `cli-${extension}-configured`, ruleFile)
      assert.strictEqual(fallback.version, '2.1.0')
      assert.deepStrictEqual(configured, fallback)
      const results = fallback.runs.flatMap((run: any) => run.results)
      const expected: Record<string, number> = { 'CWE-113': 23, 'CWE-614': 3, 'CWE-942': 3 }
      for (const [cwe, count] of Object.entries(expected))
        assert.strictEqual(results.filter((result: any) => result.message.text.startsWith(cwe)).length, count, cwe)
      assert.strictEqual(results.length, 29)
      for (const result of results) {
        const location = result.locations[0].physicalLocation
        assert.strictEqual(path.resolve(location.artifactLocation.uri), source)
        assert.ok(location.region.startLine >= 2 && location.region.startLine <= vulnerable.length + 1)
        assert.ok(location.region.startColumn > 0)
        assert.ok(result.codeFlows[0].threadFlows[0].locations.length >= 2)
        for (const step of result.codeFlows[0].threadFlows[0].locations) {
          assert.ok(!step.location.physicalLocation.region.snippet.text.includes('undefined'))
        }
        assert.strictEqual(result.sinkInfo.checkerId, HEADER_CORS_CHECKER_ID)
      }
      if (extension === 'js') {
        const disabled = path.join(artifacts, 'disabled-rule.json')
        fs.writeFileSync(
          disabled,
          JSON.stringify([
            {
              checkerIds: [HEADER_CORS_CHECKER_ID],
              headerCorsGuard: { checkHeaders: false, checkCookies: false, checkCors: false },
            },
          ])
        )
        assert.strictEqual(cli(source, 'cli-disabled', disabled, HEADER_CORS_CHECKER_ID, true), null)
        const unmatched = path.join(artifacts, 'unmatched-rule.json')
        fs.writeFileSync(unmatched, '[]')
        assert.strictEqual(cli(source, 'cli-unmatched', unmatched, HEADER_CORS_CHECKER_ID, true), null)
        assert.strictEqual(cli(source, 'cli-not-selected', ruleFile, 'callgraph', true), null)
      }
    })
  }
})
