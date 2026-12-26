import { after, before, describe, it } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import {
  analyzeJsXss,
  DEFAULT_JS_XSS_RULE,
  JS_XSS_CHECKER_ID,
  xssAccessPath,
} from '../../src/checker/taint/js/js-xss-guards'
import type { JsXssRuleConfig, XssNode } from '../../src/checker/taint/js/js-xss-guards'

const Parser = require('../../src/engine/parser/parser')
const Config = require('../../src/config')
const JsXssGuardChecker = require('../../src/checker/taint/js/js-xss-guard-checker')
const ROOT = path.resolve(__dirname, '../..')
const FILE = path.join(ROOT, 'report/js-xss-guard/in-memory.tsx')

function parse(code: string, file = FILE): XssNode {
  const ast = Parser.parseSingleFile(file, { language: 'javascript' }, new Map([[file, code.split('\n')]]))
  assert.ok(ast, 'The real JavaScript parser must produce a UAST')
  return ast
}

function scan(code: string, config: JsXssRuleConfig = {}) {
  return analyzeJsXss(parse(code), config, code)
}

function handler(body: string): string {
  return `function render(req, res, reply) { const x = req.query.name; ${body} }`
}

describe('JavaScript XSS guard: real UAST HTML sinks', () => {
  const sinks = [
    ['Express send', 'res.send(x);'],
    ['response write', 'res.write(x);'],
    ['response end', 'res.end(x);'],
    ['Fastify send', 'reply.send(x);'],
    ['response alias', 'const out=res; out.send(x);'],
    ['status chain', 'res.status(200).send(x);'],
    ['Fastify code chain', 'reply.code(200).send(x);'],
    ['HTML template', 'res.send(`<p>${x}</p>`);'],
    ['HTML concatenation', 'res.send("<p>" + x + "</p>");'],
    ['document.write', 'document.write(x);'],
    ['document.writeln', 'document.writeln(x);'],
    ['window document', 'window.document.write(x);'],
    ['variadic document.write', 'document.write("<p>", x, "</p>");'],
    ['insertAdjacentHTML', 'element.insertAdjacentHTML("beforeend", x);'],
    ['contextual fragment', 'range.createContextualFragment(x);'],
    ['jQuery static HTML', 'jQuery.html(x);'],
    ['jQuery selection', 'jQuery("p").html(x);'],
    ['dollar selection', '$("p").html(x);'],
    ['jQuery alias', 'const item=$("p"); item.html(x);'],
    ['innerHTML assignment', 'el.innerHTML=x;'],
    ['outerHTML assignment', 'el.outerHTML=x;'],
    ['computed HTML assignment', 'el["innerHTML"]=x;'],
    ['append assignment', 'el.innerHTML += x;'],
    ['HTML property assignment', 'el.dangerouslySetInnerHTML={__html:x};'],
    ['React createElement', 'React.createElement("div", {dangerouslySetInnerHTML:{__html:x}});'],
    ['React props alias', 'const props={dangerouslySetInnerHTML:{__html:x}}; React.createElement("div",props);'],
    ['React JSX runtime', 'jsx("div", {dangerouslySetInnerHTML:{__html:x}});'],
    ['JSX HTML property', 'return <div dangerouslySetInnerHTML={{__html:x}} />;'],
    ['nested JSX HTML property', 'return <main><div dangerouslySetInnerHTML={{__html:x}} /></main>;'],
    ['JSX props alias', 'const html={__html:x}; return <div dangerouslySetInnerHTML={html} />;'],
    ['JSX props spread', 'const props={dangerouslySetInnerHTML:{__html:x}}; return <div {...props}/>;'],
  ]
  for (const [name, body] of sinks) {
    it(`reports ${name}`, () => assert.strictEqual(scan(handler(body)).length, 1))
  }

  it('observes a native AssignmentExpression with a MemberAccess target', () => {
    const ast = parse('el.innerHTML = req.query.name;')
    const expression = ast.body[0].expression
    assert.strictEqual(expression.type, 'AssignmentExpression')
    assert.strictEqual(expression.left.type, 'MemberAccess')
    assert.strictEqual(xssAccessPath(expression.left), 'el.innerHTML')
  })

  it('bridges the JSX Noop without changing the analyzer-owned UAST', () => {
    const code = 'const view=<div dangerouslySetInnerHTML={{__html:req.query.name}}/>;'
    const ast = parse(code)
    const before = JSON.stringify(ast, (key, value) => (key === 'parent' ? undefined : value))
    assert.strictEqual(scan(code).length, 1)
    analyzeJsXss(ast, {}, code)
    assert.strictEqual(
      JSON.stringify(ast, (key, value) => (key === 'parent' ? undefined : value)),
      before
    )
  })
})

describe('JavaScript XSS guard: sanitizers and scalar conversions', () => {
  for (const sanitizer of DEFAULT_JS_XSS_RULE.xssGuard!.sanitizerCalls!) {
    for (const sink of [
      'res.send(SAFE);',
      'el.innerHTML=SAFE;',
      'return <div dangerouslySetInnerHTML={{__html:SAFE}}/>;',
    ]) {
      it(`accepts ${sanitizer} at ${sink}`, () => {
        assert.strictEqual(scan(handler(sink.replace('SAFE', `${sanitizer}(x)`))).length, 0)
      })
    }
  }
  for (const scalar of [
    'Number(x)',
    'parseInt(x,10)',
    'parseFloat(x)',
    'Number.parseInt(x,10)',
    'Number.parseFloat(x)',
    'Boolean(x)',
    '!!x',
    'x===true',
    'x<10',
    '+x',
    '~x',
    'x*2',
  ]) {
    it(`accepts scalar output ${scalar}`, () =>
      assert.strictEqual(scan(handler(`res.send("<p>"+(${scalar})+"</p>");`)).length, 0))
  }
  const safe = [
    ['sanitized variable', 'const html=DOMPurify.sanitize(x); res.send(html);'],
    ['sanitized alias', 'const html=escapeHtml(x); const other=html; res.send(other);'],
    ['two sanitized branches', 'let html; if(req.query.flag) html=xss(x); else html=escapeHtml(x); res.send(html);'],
    ['local sanitizer helper', 'function clean(v){return escapeHtml(v);} res.send(clean(x));'],
    ['safe helper object field', 'function fields(v){return {safe:escapeHtml(v),raw:v};} res.send(fields(x).safe);'],
    ['imported purifier alias', 'const purifier=require("dompurify"); res.send(purifier.sanitize(x));'],
    ['known literal reassignment', 'let html=x; html="fixed"; res.send(html);'],
    ['textContent assignment', 'el.textContent=x;'],
    ['innerText assignment', 'el.innerText=x;'],
    ['res.json output', 'res.json({name:x});'],
    ['JSON object response', 'res.send({name:x});'],
    ['plain text response', 'res.type("text/plain"); res.send(x);'],
    ['plain text chain', 'res.type("text/plain; charset=utf-8").send(x);'],
    ['JSON content type', 'res.setHeader("Content-Type","application/json"); res.end(x);'],
    ['case-insensitive content type', 'res.setHeader("CONTENT-TYPE","Application/JSON; charset=UTF-8"); res.write(x);'],
    ['JSON suffix MIME', 'res.type("application/problem+json").send(x);'],
    ['response header alias', 'const out=res; out.type("text/plain"); res.send(x);'],
    ['ordinary JSX interpolation', 'return <p>{x}</p>;'],
    ['ordinary html method', 'template.html(x);'],
    ['insert position is not HTML input', 'el.insertAdjacentHTML(x,"fixed");'],
    ['HTML getter has no input', '$("p").html();'],
    ['constant output', 'res.send("fixed");'],
    ['unused unsafe props', 'const props={dangerouslySetInnerHTML:{__html:x}};'],
    [
      'later safe JSX prop',
      'const safe={dangerouslySetInnerHTML:{__html:escapeHtml(x)}}; return <div dangerouslySetInnerHTML={{__html:x}} {...safe}/>;',
    ],
  ]
  for (const [name, body] of safe) it(`suppresses ${name}`, () => assert.strictEqual(scan(handler(body)).length, 0))
})

describe('JavaScript XSS guard: finite allowlists and branch dominance', () => {
  const cases: Array<[string, string, number]> = [
    ['strict boolean type reject', 'if(typeof x!=="boolean")return; res.send(x);', 0],
    ['strict number type reject', 'if(typeof x!=="number")return; res.send(x);', 0],
    ['strict number type accept', 'if(typeof x==="number")res.send(x);', 0],
    ['finite number reject', 'if(!Number.isFinite(x))return; res.send(x);', 0],
    ['integer reject', 'if(!Number.isInteger(x))return; res.send(x);', 0],
    ['string type is insufficient', 'if(typeof x!=="string")return; res.send(x);', 1],
    ['terminating reject', 'const A=["new","old"]; if(!A.includes(x)) return; res.send(x);', 0],
    ['throwing reject', 'const A=["new","old"]; if(!A.includes(x)) throw new Error("invalid"); res.send(x);', 0],
    ['accept branch', 'const A=["new","old"]; if(A.includes(x)) res.send(x);', 0],
    ['accept else branch', 'const A=["new","old"]; if(!A.includes(x)) return; else res.send(x);', 0],
    ['strict constant accept', 'if(x==="new") res.send(x);', 0],
    ['strict constant reject', 'if(x!=="new") return; res.send(x);', 0],
    ['reverse strict constant', 'if("new"===x) res.send(x);', 0],
    ['numeric constant accept', 'if(x===42) res.send(x);', 0],
    ['boolean constant accept', 'if(x===true) res.send(x);', 0],
    ['logical accept expression', 'const A=["new"]; A.includes(x) && res.send(x);', 0],
    ['logical rejected expression', 'const A=["new"]; !A.includes(x) || res.send(x);', 0],
    ['nonterminating reject', 'const A=["new"]; if(!A.includes(x)) console.log("invalid"); res.send(x);', 1],
    ['nested nonterminating reject', 'const A=["new"]; if(!A.includes(x)){if(req.query.flag)return;} res.send(x);', 1],
    ['unrelated validation', 'const A=["new"]; if(!A.includes(req.query.other)) return; res.send(x);', 1],
    ['late validation', 'const A=["new"]; res.send(x); if(!A.includes(x))return;', 1],
    ['unknown uppercase list', 'if(!ALLOWED_BADGES.includes(x))return; res.send(x);', 1],
    ['request-derived list', 'const A=req.body.allowed; if(!A.includes(x))return; res.send(x);', 1],
    ['HTML-bearing list', 'const A=["<b>new</b>"]; if(!A.includes(x))return; res.send(x);', 1],
    ['mutated list', 'const A=["new"]; A[0]=req.query.other; if(!A.includes(x))return; res.send(x);', 1],
    ['push mutation', 'const A=["new"]; A.push(req.query.other); if(!A.includes(x))return; res.send(x);', 1],
    ['unknown list mutation', 'const A=["new"]; mutate(A); if(!A.includes(x))return; res.send(x);', 1],
    [
      'list alias mutation across a join',
      'const A=["new"]; const alias=A; if(req.query.flag){} alias[0]=req.query.other; if(!A.includes(x))return; res.send(x);',
      1,
    ],
    ['loose comparison', 'if(x=="new") res.send(x);', 1],
    [
      'validation followed by tainted reassignment',
      'let html=x; const A=["new"]; if(!A.includes(html))return; html=req.query.other; res.send(html);',
      1,
    ],
    ['fresh read after validation', 'const A=["new"]; if(!A.includes(x))return; res.send(req.query.name);', 1],
    ['allowlist on only one branch', 'const A=["new"]; if(req.query.flag){if(!A.includes(x))return;} res.send(x);', 1],
    ['safe and unsafe branch merge', 'let html=x; if(req.query.flag)html=escapeHtml(x); res.send(html);', 1],
  ]
  for (const [name, body, expected] of cases) {
    it(`handles ${name}`, () => assert.strictEqual(scan(handler(body)).length, expected))
  }
})

describe('JavaScript XSS guard: ineffective guards remain findings', () => {
  const cases = [
    ['replace a script tag', 'res.send(x.replace("<script>",""));'],
    ['URI encoder', 'res.send(encodeURI(x));'],
    ['URI component encoder', 'res.send(encodeURIComponent(x));'],
    ['JSON.stringify', 'res.send(JSON.stringify(x));'],
    ['wrong sanitized value', 'DOMPurify.sanitize(req.query.other); res.send(x);'],
    ['ignored sanitizer return', 'DOMPurify.sanitize(x); res.send(x);'],
    ['late sanitization', 'res.send(x); DOMPurify.sanitize(x);'],
    ['tainted reassignment', 'let html=DOMPurify.sanitize(x); html=req.query.other; res.send(html);'],
    ['raw concatenation after sanitization', 'res.send(escapeHtml(x)+req.query.other);'],
    ['raw append after sanitization', 'let html=escapeHtml(x); html+=req.query.other; res.send(html);'],
    ['HTML MIME', 'res.type("text/html").send(x);'],
    ['late plain MIME', 'res.send(x); res.type("text/plain");'],
    ['wrong response MIME', 'reply.type("text/plain"); res.send(x);'],
    ['DOM sink ignores response MIME', 'res.type("text/plain"); el.innerHTML=x;'],
    ['conditional response MIME', 'if(req.query.flag)res.type("text/plain"); res.send(x);'],
    ['HTML MIME overwrite', 'res.type("text/plain"); res.type("text/html"); res.send(x);'],
    ['dynamic MIME overwrite', 'res.type("text/plain"); res.type(req.query.mime); res.send(x);'],
    [
      'dynamic header overwrite',
      'res.type("text/plain"); res.setHeader(req.query.header,req.query.value); res.send(x);',
    ],
    ['sanitizer spelling on another receiver', 'res.send(other.sanitize(x));'],
    ['shadowed sanitizer function', 'function escapeHtml(v){return v;} res.send(escapeHtml(x));'],
    ['shadowed sanitizer object', 'const DOMPurify={sanitize(v){return v;}}; res.send(DOMPurify.sanitize(x));'],
    ['textContent read in HTML context', 'el.textContent=x; document.write(el.textContent);'],
    ['numeric output mixed with raw data', 'res.send(Number(x)+req.query.other);'],
    ['ordinary string conversion', 'res.send(String(x));'],
    ['unknown function preserves input taint', 'res.send(transform(x));'],
    ['local function forwards input', 'function identity(v){return v;} res.send(identity(x));'],
    ['object property flow', 'const data={html:x}; el.innerHTML=data.html;'],
    ['safe sibling does not sanitize another property', 'const data={safe:escapeHtml(x),raw:x}; res.send(data.raw);'],
    [
      'JSX sanitizer on wrong property',
      'const data={safe:escapeHtml(x),raw:x}; return <div dangerouslySetInnerHTML={{__html:data.raw}}/>;',
    ],
  ]
  for (const [name, body] of cases) it(`reports ${name}`, () => assert.strictEqual(scan(handler(body)).length, 1))
})

describe('JavaScript XSS guard: sources, configuration, and integration hooks', () => {
  const importedSanitizers = [
    ['ESM default purifier', 'import purify from "dompurify";', 'purify.sanitize'],
    ['ESM named purifier method', 'import {sanitize as clean} from "dompurify";', 'clean'],
    ['ESM HTML sanitizer', 'import clean from "sanitize-html";', 'clean'],
    ['ESM XSS sanitizer', 'import clean from "xss";', 'clean'],
    ['ESM named escape', 'import {escape as clean} from "lodash";', 'clean'],
  ]
  for (const [name, imported, sanitizer] of importedSanitizers) {
    it(`recognizes ${name}`, () =>
      assert.strictEqual(scan(`${imported} ${handler(`res.send(${sanitizer}(x));`)}`).length, 0))
  }
  it('keeps an unknown local import tainted', () =>
    assert.strictEqual(scan(`import clean from "./clean"; ${handler('res.send(clean(x));')}`).length, 1))
  it('keeps a shadowing sanitizer parameter tainted', () =>
    assert.strictEqual(scan('function f(req,res,escapeHtml){res.send(escapeHtml(req.query.name));}').length, 1))
  it('analyzes exported TypeScript handlers', () =>
    assert.strictEqual(
      scan('export function f(req: any,res: any){const x: string=req.query.name;res.send(x);}').length,
      1
    ))
  it('uses later module constants in an exported handler', () =>
    assert.strictEqual(
      scan('export function f(req,res){const x=req.query.name;if(!A.includes(x))return;res.send(x);}const A=["new"];')
        .length,
      0
    ))
  it('analyzes both try and catch HTML sinks', () =>
    assert.strictEqual(scan(handler('try{res.send(x);}catch(e){res.send(req.body.name);}')).length, 2))
  it('does not cap the number of findings', () => {
    const code = Array.from({ length: 75 }, (_, index) => `document.write(req.query.value${index});`).join('\n')
    assert.strictEqual(scan(code).length, 75)
  })
  for (const source of [
    'req.query.name',
    'req.body.name',
    'req.params.name',
    'req.headers.name',
    'req.url',
    'request.query.name',
    'ctx.query.name',
    'window.location.hash',
    'document.URL',
    'document.referrer',
    'document.cookie',
    'event.data',
    'event.target.value',
  ]) {
    it(`tracks source ${source}`, () => assert.strictEqual(scan(`document.write(${source});`).length, 1))
  }
  it('tracks a request member alias', () =>
    assert.strictEqual(scan('const q=req.query; document.write(q.name);').length, 1))
  it('keeps an unrelated safe object field safe', () =>
    assert.strictEqual(scan(handler('const data={safe:"fixed",raw:x}; res.send(data.safe);')).length, 0))
  it('adds configured sources and call sinks without losing defaults', () => {
    assert.strictEqual(
      scan('renderHtml(input.html); document.write(req.query.name);', {
        xssGuard: { sourcePrefixes: ['input.html'] },
        sinks: { FuncCallTaintSink: [{ fsig: 'renderHtml', args: ['0'] }] },
      }).length,
      2
    )
  })
  it('honors the configured sink argument index', () => {
    assert.strictEqual(
      scan('renderHtml(req.query.name,"fixed");', {
        sinks: { FuncCallTaintSink: [{ fsig: 'renderHtml', args: ['1'] }] },
      }).length,
      0
    )
  })
  it('adds explicit project sanitizer contracts', () =>
    assert.strictEqual(
      scan(handler('res.send(projectEscape(x));'), { xssGuard: { sanitizerCalls: ['projectEscape'] } }).length,
      0
    ))
  it('keeps the example configuration identical to the built-in fallback', () => {
    const rules = JSON.parse(
      fs.readFileSync(path.join(ROOT, 'resource/example-rule-config/rule_config_js_xss_guard.json'), 'utf8')
    )
    assert.deepStrictEqual(rules, [{ checkerIds: [JS_XSS_CHECKER_ID], ...DEFAULT_JS_XSS_RULE }])
  })
  it('registers immediately after taint_flow_test and stays outside checker packs', () => {
    const registry = JSON.parse(fs.readFileSync(path.join(ROOT, 'resource/checker/checker-config.json'), 'utf8'))
    const anchor = registry.findIndex((entry: any) => entry.checkerId === 'taint_flow_test')
    assert.strictEqual(registry[anchor + 1].checkerId, JS_XSS_CHECKER_ID)
    assert.ok(
      !fs.readFileSync(path.join(ROOT, 'resource/checker/checker-pack-config.json'), 'utf8').includes(JS_XSS_CHECKER_ID)
    )
  })
  it('emits native findings from both file-manager record formats', () => {
    const previous = Config.analyzer
    try {
      Config.analyzer = 'JavaScriptAnalyzer'
      const findings: any[] = []
      const checker = new JsXssGuardChecker({
        newFinding: (finding: any, strategy: string) => findings.push({ finding, strategy }),
      })
      const unit = parse(handler('el.innerHTML=x;'))
      checker.triggerAtStartOfAnalyze({
        fileManager: { [FILE]: { astNode: unit }, alias: 'uuid' },
        symbolTable: new Map([['uuid', { ast: { node: unit } }]]),
      })
      assert.strictEqual(findings.length, 1)
      assert.strictEqual(findings[0].strategy, 'taintflow')
      assert.strictEqual(findings[0].finding.type, JS_XSS_CHECKER_ID)
      assert.strictEqual(findings[0].finding.trace[0].tag, 'SOURCE: ')
      assert.strictEqual(findings[0].finding.trace.at(-1).tag, 'SINK: ')
    } finally {
      Config.analyzer = previous
    }
  })
  it('does not run in another language analyzer', () => {
    const previous = Config.analyzer
    try {
      Config.analyzer = 'PythonAnalyzer'
      const checker = new JsXssGuardChecker({ newFinding: () => assert.fail('wrong analyzer') })
      checker.triggerAtStartOfAnalyze({
        fileManager: { [FILE]: { astNode: parse('document.write(req.query.name);') } },
      })
    } finally {
      Config.analyzer = previous
    }
  })
})

describe('JavaScript XSS guard: actual CLI and SARIF', function () {
  this.timeout(120000)
  let temporary: string
  let fallback: any[]
  let configured: any[]
  let jsx: any[]

  function cli(file: string, explicitRules: boolean): any[] {
    const report = path.join(temporary, `${path.basename(file)}-${explicitRules ? 'rules' : 'fallback'}`)
    const args = [
      '-r',
      './node_modules/tsx/dist/cjs/index.cjs',
      'src/main.ts',
      '--sourcePath',
      file,
      '--language',
      'javascript',
      '--analyzer',
      'JavaScriptAnalyzer',
      '--checkerIds',
      JS_XSS_CHECKER_ID,
      '--report',
      report,
      '--intermediate-dir',
      path.join(report, 'cache'),
    ]
    if (explicitRules) args.push('--ruleConfigFile', 'resource/example-rule-config/rule_config_js_xss_guard.json')
    const result = spawnSync(process.execPath, args, {
      cwd: ROOT,
      encoding: 'utf8',
      timeout: 90000,
      maxBuffer: 8 * 1024 * 1024,
    })
    assert.ifError(result.error)
    assert.strictEqual(result.status, 0, `${result.stdout}\n${result.stderr}`.slice(-10000))
    const sarifPath = path.join(report, 'report.sarif')
    assert.ok(fs.existsSync(sarifPath), `CLI must write SARIF: ${result.stdout}\n${result.stderr}`.slice(-10000))
    const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'))
    assert.strictEqual(sarif.version, '2.1.0')
    return sarif.runs.flatMap((run: any) => run.results || [])
  }

  before(() => {
    const reportRoot = path.join(ROOT, 'report')
    fs.mkdirSync(reportRoot, { recursive: true })
    temporary = fs.mkdtempSync(path.join(reportRoot, 'js-xss-guard-'))
    const file = path.join(temporary, 'fixture.ts')
    fs.writeFileSync(
      file,
      [
        'function unsafe(req,res){ res.send(`<p>${req.query.name}</p>`); }',
        'function dom(req){ element.innerHTML=req.body.html; }',
        'function encoded(req,res){ res.send(escapeHtml(req.query.name)); }',
        'function plain(req,res){ res.type("text/plain").send(req.query.name); }',
        'function badGuard(req,res){ res.send(encodeURI(req.query.name)); }',
        'function allow(req,res){const A=["new","old"];const x=req.query.badge;if(!A.includes(x))return;res.send(x);}',
        'function overwrite(req,res){let html=DOMPurify.sanitize(req.query.name);html=req.query.other;res.send(html);}',
        'function json(req,res){res.json({name:req.query.name});}',
      ].join('\n'),
      'utf8'
    )
    const jsxFile = path.join(temporary, 'view.tsx')
    fs.writeFileSync(
      jsxFile,
      [
        'function unsafe(req){return <main><div dangerouslySetInnerHTML={{__html:req.query.name}}/></main>;}',
        'function safe(req){return <div dangerouslySetInnerHTML={{__html:DOMPurify.sanitize(req.query.name)}}/>;}',
        'function ordinary(req){return <p>{req.query.name}</p>;}',
      ].join('\n'),
      'utf8'
    )
    fallback = cli(file, false)
    configured = cli(file, true)
    jsx = cli(jsxFile, false)
  })

  after(() => {
    if (temporary) {
      assert.strictEqual(path.dirname(path.resolve(temporary)), path.join(ROOT, 'report'))
      fs.rmSync(temporary, { recursive: true, force: true })
    }
  })

  it('finds exactly the four unsafe flows with the built-in fallback', () => assert.strictEqual(fallback.length, 4))
  it('finds the same four flows using the example rule config', () => assert.strictEqual(configured.length, 4))
  it('keeps accurate fixture line numbers', () =>
    assert.deepStrictEqual(
      fallback.map((result) => result.locations[0].physicalLocation.region.startLine).sort((a, b) => a - b),
      [1, 2, 5, 7]
    ))
  it('marks every native SARIF result as CWE-79 from this checker', () => {
    for (const result of [...fallback, ...configured, ...jsx]) {
      assert.strictEqual(result.sinkInfo.checkerId, JS_XSS_CHECKER_ID)
      assert.ok(result.message.text.includes('CWE-79'))
    }
  })
  it('writes source and sink codeFlow locations with real files', () => {
    for (const result of fallback) {
      const locations = result.codeFlows[0].threadFlows[0].locations
      assert.ok(locations.length >= 2)
      assert.ok(
        locations.every((step: any) => step.location.physicalLocation.artifactLocation.uri.includes('fixture.ts'))
      )
      assert.ok(locations.every((step: any) => step.location.physicalLocation.region.startLine >= 1))
    }
  })
  it('bridges JSX HTML sinks in the actual single-file analyzer', () => assert.strictEqual(jsx.length, 1))
  it('keeps the JSX finding on the original source line', () =>
    assert.strictEqual(jsx[0].locations[0].physicalLocation.region.startLine, 1))
})
