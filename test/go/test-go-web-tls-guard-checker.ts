import { before, describe, it } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { execFileSync, spawnSync } from 'child_process'
import { GoWebTlsGuards, type GoWebNode, type GoWebSink } from '../../src/checker/taint/go/go-web-tls-guards'

const Checker = require('../../src/checker/taint/go/go-web-tls-guard-checker')
const { DEFAULT_GO_WEB_TLS_RULE: fallback, GO_WEB_TLS_CHECKER_ID: checkerId } = Checker
const root = path.resolve(__dirname, '../..')
const artifactRoot = path.join(root, 'logs/pr49-validation-artifacts')
const configuredRulePath = path.join(root, 'resource/example-rule-config/rule_config_go_web_tls_guard.json')
const relative =
  'u.Scheme == "" && u.Host == "" && strings.HasPrefix(u.Path, "/") && !strings.HasPrefix(u.Path, "//") && !strings.Contains(u.Path, "\\\\")'
const redirect = 'http.Redirect(w,r,target,302)'
const htmlSink = '_ = template.HTML(target)'
const parse = 'u, _ := url.Parse(target);'
const hosts = 'allowed := map[string]bool{"trusted.example":true,"also.example":true};'

interface Case {
  name: string
  code: string
  cwe?: 'CWE-601' | 'CWE-79' | 'CWE-295'
  safe?: boolean
  noSink?: boolean
}

// These are source-only fixtures: no server, browser, TLS connection or attack is executed.
const cases: Case[] = [
  { name: 'redirect_direct', code: redirect, cwe: 'CWE-601' },
  { name: 'redirect_gin', code: 'g.Redirect(302,g.Query("next"))', cwe: 'CWE-601' },
  { name: 'redirect_echo', code: 'e.Redirect(302,e.QueryParam("next"))', cwe: 'CWE-601' },
  { name: 'redirect_fiber', code: 'f.Redirect(f.Query("next"),302)', cwe: 'CWE-601' },
  { name: 'header_set', code: 'w.Header().Set("Location",target)', cwe: 'CWE-601' },
  { name: 'header_add_lowercase', code: 'w.Header().Add("location",target)', cwe: 'CWE-601' },
  { name: 'header_mixedcase', code: 'h := w.Header(); name := "lOcAtIoN"; h.Set(name,target)', cwe: 'CWE-601' },
  { name: 'header_other', code: 'w.Header().Set("X-Request-ID",target)', noSink: true },
  { name: 'header_other_add', code: 'name := "X-Request-ID"; w.Header().Add(name,target)', noSink: true },
  { name: 'redirect_relative', code: `${parse} if ${relative} { ${redirect} }`, cwe: 'CWE-601', safe: true },
  {
    name: 'redirect_relative_early_return',
    code: `${parse} if !(${relative}) { return }; ${redirect}`,
    cwe: 'CWE-601',
    safe: true,
  },
  {
    name: 'redirect_relative_nested',
    code: `${parse} if u.Scheme != "" || u.Host != "" {return}; if strings.HasPrefix(u.Path,"/") { if !strings.HasPrefix(u.Path,"//") && !strings.Contains(u.Path,"\\\\") { ${redirect} } }`,
    cwe: 'CWE-601',
    safe: true,
  },
  {
    name: 'redirect_host_map',
    code: `${parse} ${hosts} if allowed[u.Hostname()] && u.Scheme == "https" { ${redirect} }`,
    cwe: 'CWE-601',
    safe: true,
  },
  {
    name: 'redirect_host_map_two_schemes',
    code: `${parse} ${hosts} if allowed[u.Hostname()] && (u.Scheme == "https" || u.Scheme == "http") { http.Redirect(w,r,u.String(),302) }`,
    cwe: 'CWE-601',
    safe: true,
  },
  {
    name: 'redirect_host_map_comma_ok',
    code: `${parse} ${hosts} if _,ok:=allowed[u.Hostname()]; ok && u.Scheme=="https" { ${redirect} }`,
    cwe: 'CWE-601',
    safe: true,
  },
  {
    name: 'redirect_host_map_alias',
    code: `${parse} ${hosts} host:=u.Hostname(); scheme:=u.Scheme; if allowed[host] && scheme=="https" { ${redirect} }`,
    cwe: 'CWE-601',
    safe: true,
  },
  {
    name: 'redirect_host_switch',
    code: `${parse} switch u.Hostname() { case "trusted.example", "also.example": if u.Scheme == "https" { ${redirect} }; default: return }`,
    cwe: 'CWE-601',
    safe: true,
  },
  {
    name: 'redirect_route_map',
    code: 'routes := map[string]string{"home":"/home","help":"/help"}; target = routes[target]; ' + redirect,
    cwe: 'CWE-601',
    safe: true,
  },
  {
    name: 'redirect_route_switch',
    code: `switch target {case "home": target="/home"; case "help": target="/help"; default: return}; ${redirect}`,
    cwe: 'CWE-601',
    safe: true,
  },
  {
    name: 'redirect_route_switch_inside',
    code: `switch target {case "/home", "/help": ${redirect}; default: return}`,
    cwe: 'CWE-601',
    safe: true,
  },
  { name: 'redirect_constant', code: 'http.Redirect(w,r,"/home",302)', cwe: 'CWE-601', safe: true },
  { name: 'redirect_slash_only', code: `if strings.HasPrefix(target,"/") { ${redirect} }`, cwe: 'CWE-601' },
  {
    name: 'redirect_host_prefix',
    code: `if strings.HasPrefix(target,"https://trusted.example") { ${redirect} }`,
    cwe: 'CWE-601',
  },
  { name: 'redirect_contains', code: `if strings.Contains(target,"trusted.example") { ${redirect} }`, cwe: 'CWE-601' },
  {
    name: 'redirect_regex',
    code: `ok,_ := regexp.MatchString("trusted.example",target); if ok { ${redirect} }`,
    cwe: 'CWE-601',
  },
  {
    name: 'redirect_host_without_scheme',
    code: `${parse} ${hosts} if allowed[u.Hostname()] { ${redirect} }`,
    cwe: 'CWE-601',
  },
  {
    name: 'redirect_host_switch_without_scheme',
    code: `${parse} switch u.Hostname() {case "trusted.example": ${redirect}}`,
    cwe: 'CWE-601',
  },
  { name: 'redirect_scheme_only', code: `${parse} if u.Scheme == "https" { ${redirect} }`, cwe: 'CWE-601' },
  {
    name: 'redirect_missing_backslash',
    code: `${parse} if u.Scheme=="" && u.Host=="" && strings.HasPrefix(u.Path,"/") && !strings.HasPrefix(u.Path,"//") {${redirect}}`,
    cwe: 'CWE-601',
  },
  { name: 'redirect_wrong_parse', code: `u,_ := url.Parse("/home"); if ${relative} { ${redirect} }`, cwe: 'CWE-601' },
  {
    name: 'redirect_reassigned',
    code: `${parse} if ${relative} { target=r.FormValue("other"); ${redirect} }`,
    cwe: 'CWE-601',
  },
  {
    name: 'redirect_mutated_url',
    code: `${parse} if ${relative} { u.Host="other.example"; ${redirect} }`,
    cwe: 'CWE-601',
  },
  {
    name: 'redirect_mutated_alias',
    code: `${parse} alias:=u; if ${relative} { alias.Host="other.example"; ${redirect} }`,
    cwe: 'CWE-601',
  },
  { name: 'redirect_guard_after_sink', code: `${parse} ${redirect}; if ${relative} {return}`, cwe: 'CWE-601' },
  {
    name: 'redirect_permissive_or',
    code: `${parse} if (${relative}) || r.FormValue("bypass")=="yes" { ${redirect} }`,
    cwe: 'CWE-601',
  },
  { name: 'redirect_else_path', code: `${parse} if ${relative} { return } else { ${redirect} }`, cwe: 'CWE-601' },
  {
    name: 'redirect_nonterminating_reject',
    code: `${parse} if !(${relative}) {fmt.Println("rejected")}; ${redirect}`,
    cwe: 'CWE-601',
  },
  { name: 'redirect_escaped_html', code: 'target=html.EscapeString(target); ' + redirect, cwe: 'CWE-601' },
  {
    name: 'redirect_mutated_map',
    code: `${parse} ${hosts} allowed[target]=true; if allowed[u.Hostname()] && u.Scheme=="https" { ${redirect} }`,
    cwe: 'CWE-601',
  },
  ...['HTML', 'JS', 'URL', 'HTMLAttr'].map(
    (type): Case => ({ name: `xss_template_${type}`, code: `_ = template.${type}(target)`, cwe: 'CWE-79' })
  ),
  { name: 'xss_write_string', code: 'io.WriteString(w,target)', cwe: 'CWE-79' },
  { name: 'xss_fprintf', code: 'fmt.Fprintf(w,"<div>%s</div>",target)', cwe: 'CWE-79' },
  { name: 'xss_fprintf_format', code: 'fmt.Fprintf(w,target)', cwe: 'CWE-79' },
  {
    name: 'xss_replace_blocklist',
    code: 'target=strings.ReplaceAll(target,"<script>",""); ' + htmlSink,
    cwe: 'CWE-79',
  },
  ...['html.EscapeString', 'template.HTMLEscapeString', 'url.QueryEscape'].map(
    (escape): Case => ({
      name: `xss_${escape.replace('.', '_')}`,
      code: `target=${escape}(target); ${htmlSink}`,
      cwe: 'CWE-79',
      safe: true,
    })
  ),
  {
    name: 'xss_bluemonday_inline',
    code: '_ = template.HTML(bluemonday.UGCPolicy().Sanitize(target))',
    cwe: 'CWE-79',
    safe: true,
  },
  {
    name: 'xss_bluemonday_policy',
    code: 'p:=bluemonday.StrictPolicy(); target=p.Sanitize(target); ' + htmlSink,
    cwe: 'CWE-79',
    safe: true,
  },
  { name: 'xss_atoi', code: 'n,_:=strconv.Atoi(target); fmt.Fprintf(w,"<div>%d</div>",n)', cwe: 'CWE-79', safe: true },
  {
    name: 'xss_parseint',
    code: 'n,_:=strconv.ParseInt(target,10,64); target=fmt.Sprint(n); ' + htmlSink,
    cwe: 'CWE-79',
    safe: true,
  },
  {
    name: 'xss_constant_map',
    code: 'tags:=map[string]string{"bold":"<b>ok</b>","em":"<em>ok</em>"}; target=tags[target]; ' + htmlSink,
    cwe: 'CWE-79',
    safe: true,
  },
  {
    name: 'xss_constant_switch',
    code: `switch target {case "bold": target="<b>ok</b>"; default: target="<p>ok</p>"}; ${htmlSink}`,
    cwe: 'CWE-79',
    safe: true,
  },
  {
    name: 'xss_allowlist_switch',
    code: `switch target {case "blue", "green": ${htmlSink}; default: return}`,
    cwe: 'CWE-79',
    safe: true,
  },
  { name: 'xss_mixed', code: 'target=html.EscapeString(target)+r.FormValue("other"); ' + htmlSink, cwe: 'CWE-79' },
  {
    name: 'xss_reassigned',
    code: 'target=html.EscapeString(target); target=r.FormValue("other"); ' + htmlSink,
    cwe: 'CWE-79',
  },
  { name: 'xss_wrong_value', code: '_ = html.EscapeString(target); ' + htmlSink, cwe: 'CWE-79' },
  { name: 'xss_shadowed_escape', code: '{target:=html.EscapeString(target); _=target}; ' + htmlSink, cwe: 'CWE-79' },
  {
    name: 'xss_file_writer',
    code: 'fmt.Fprintf(os.Stdout,"%s",target); io.WriteString(os.Stdout,target)',
    noSink: true,
  },
  { name: 'tls_literal_true', code: '_ = &tls.Config{InsecureSkipVerify:true}', cwe: 'CWE-295' },
  { name: 'tls_literal_false', code: '_ = tls.Config{InsecureSkipVerify:false}', cwe: 'CWE-295', safe: true },
  { name: 'tls_default', code: '_ = &tls.Config{}', noSink: true },
  { name: 'tls_assignment_true', code: 'cfg:=&tls.Config{}; cfg.InsecureSkipVerify=true', cwe: 'CWE-295' },
  {
    name: 'tls_assignment_false',
    code: 'cfg:=&tls.Config{}; cfg.InsecureSkipVerify=false',
    cwe: 'CWE-295',
    safe: true,
  },
  {
    name: 'tls_boolean_alias',
    code: 'insecure:=true; cfg:=&tls.Config{}; cfg.InsecureSkipVerify=insecure',
    cwe: 'CWE-295',
  },
  {
    name: 'tls_tainted_literal',
    code: 'flag,_:=strconv.ParseBool(target); _=&tls.Config{InsecureSkipVerify:flag}',
    cwe: 'CWE-295',
  },
  {
    name: 'tls_tainted_assignment',
    code: 'flag,_:=strconv.ParseBool(target); cfg:=&tls.Config{}; cfg.InsecureSkipVerify=flag',
    cwe: 'CWE-295',
  },
  { name: 'tls_other_struct', code: '_ = Other{InsecureSkipVerify:true}', noSink: true },
  { name: 'tls_constant_expression', code: '_=&tls.Config{InsecureSkipVerify: !false && true}', cwe: 'CWE-295' },
  {
    name: 'xss_allowlist_map',
    code: 'allowed:=map[string]bool{"blue":true,"green":true}; if allowed[target] {' + htmlSink + '}',
    cwe: 'CWE-79',
    safe: true,
  },
  {
    name: 'xss_loop_reassignment',
    code: 'target=html.EscapeString(target); for i:=0;i<2;i++ {io.WriteString(w,target); target=r.FormValue("other")}',
    cwe: 'CWE-79',
  },
  { name: 'xss_policy_spoof', code: 'p:=Other{}; target=p.Sanitize(target); ' + htmlSink, cwe: 'CWE-79' },
  {
    name: 'redirect_unknown_helper_mutates',
    code: `${parse} if ${relative} { unknown(u); ${redirect} }`,
    cwe: 'CWE-601',
  },
  {
    name: 'redirect_unknown_method_mutates',
    code: `${parse} if ${relative} { obj:=Other{}; obj.Set(u); ${redirect} }`,
    cwe: 'CWE-601',
  },
]

const imports = `import (
 web "net/http"
 neturl "net/url"
 tmpl "html/template"
 "html"
 "strings"
 "regexp"
 "strconv"
 "fmt"
 "io"
 "os"
 "crypto/tls"
 "github.com/gin-gonic/gin"
 "github.com/labstack/echo/v4"
 "github.com/gofiber/fiber/v2"
 "github.com/microcosm-cc/bluemonday"
)`
const aliasImports = (code: string) =>
  code
    .replace(/\bhttp\./g, 'web.')
    .replace(/\burl\./g, 'neturl.')
    .replace(/\btemplate\./g, 'tmpl.')

function collectUnits(pkg: any): GoWebNode[] {
  return [
    ...Object.values(pkg.files || {}).map((file: any) => file.node),
    ...Object.values(pkg.subs || {}).flatMap(collectUnits),
  ]
}

describe('Go web/TLS guard checker: real Go AST and CLI', function () {
  this.timeout(240000)
  let binary: string
  let fixture: string
  let guards: GoWebTlsGuards
  let units: GoWebNode[]
  const expectedLines = new Map<string, Case>()

  before(() => {
    fs.mkdirSync(artifactRoot, { recursive: true })
    binary =
      process.env.YASA_UAST4GO ||
      [path.join(root, 'deps/uast4go/uast4go'), path.join(artifactRoot, 'uast4go')].find(fs.existsSync) ||
      ''
    assert.ok(
      binary && fs.existsSync(binary),
      'Set YASA_UAST4GO to a real executable uast4go; these tests do not skip parser/CLI checks'
    )
    fixture = fs.mkdtempSync(path.join(artifactRoot, 'go-web-tls-'))
    let source = `package main\n${imports}\ntype Other struct {InsecureSkipVerify bool}\n`
    for (const test of cases) {
      const begin = source.split('\n').length
      source += aliasImports(
        `func ${test.name}(w http.ResponseWriter,r *http.Request,g *gin.Context,e echo.Context,f *fiber.Ctx) {\n target:=r.FormValue("target")\n _=target\n ${test.code}\n}\n`
      )
      expectedLines.set(String(begin + 3), test)
    }
    source += 'func main() {}\n'
    const file = path.join(fixture, 'main.go')
    fs.writeFileSync(file, source)
    fs.writeFileSync(path.join(fixture, 'go.mod'), 'module example.test/webtls\n\ngo 1.20\n')
    const astFile = path.join(fixture, 'ast.json')
    execFileSync(binary, ['-single', `-rootDir=${file}`, `-output=${astFile}`], { timeout: 120000 })
    const ast = JSON.parse(fs.readFileSync(astFile, 'utf8'))
    units = collectUnits(ast.packageInfo || ast[0])
    assert.ok(units.length)
    guards = new GoWebTlsGuards([...fallback.sinks.FuncCallTaintSink, ...fallback.sinks.FieldTaintSink])
    units.forEach((unit) => guards.analyze(unit))
  })

  for (const test of cases) {
    it(`AST ${test.name}: ${test.noSink ? 'not a sink' : test.safe ? 'suppressed' : test.cwe}`, () => {
      const sinks = [...guards.sinks.values()].flat().filter((sink) => sink.functionNode?.id?.name === test.name)
      if (test.noSink) assert.strictEqual(sinks.length, 0)
      else {
        assert.ok(sinks.length, `missing sink: ${test.code}`)
        for (const sink of sinks) {
          assert.strictEqual(sink.rule.attribute, test.cwe)
          assert.ok(
            sink.node.loc?.sourcefile && sink.node.loc?.start?.line > 0,
            'sink must have a real source location'
          )
          if (test.safe) assert.strictEqual(sink.safe, true, test.code)
          if (!test.safe && !sink.safe)
            assert.ok(sink.source || sink.staticTrue, 'unsafe fixture needs real source or statically true TLS setting')
        }
        if (!test.safe)
          assert.ok(
            sinks.some((sink) => !sink.safe),
            test.code
          )
      }
    })
  }

  it('has an identical independent fallback and standalone rule configuration', () => {
    assert.deepStrictEqual(JSON.parse(fs.readFileSync(configuredRulePath, 'utf8')), [fallback])
  })

  it('registers exactly after go-main-entryPoints-collection and remains opt-in', () => {
    const config = JSON.parse(fs.readFileSync(path.join(root, 'resource/checker/checker-config.json'), 'utf8'))
    const index = config.findIndex((entry: any) => entry.checkerId === checkerId)
    assert.strictEqual(config[index - 1].checkerId, 'go-main-entryPoints-collection')
    assert.strictEqual(config[index + 1].checkerId, 'sync.Once.Do-builtIn')
    assert.strictEqual(config.filter((entry: any) => entry.checkerId === checkerId).length, 1)
    assert.strictEqual(config[index].checkerPath, 'checker/taint/go/go-web-tls-guard-checker.ts')
    assert.ok(
      !fs.readFileSync(path.join(root, 'resource/checker/checker-pack-config.json'), 'utf8').includes(checkerId)
    )
  })

  it('respects an explicit empty sink list', () => {
    const empty = new GoWebTlsGuards([])
    units.forEach((unit) => empty.analyze(unit))
    assert.strictEqual(empty.sinks.size, 0)
  })

  it('runs real Go CLI scans with exact fallback/configured SARIF 2.1.0 parity', () => {
    const run = (configured: boolean) => {
      const report = path.join(fixture, configured ? 'configured-report' : 'fallback-report')
      const args = [
        '--require',
        'tsx/cjs',
        path.join(root, 'src/main.ts'),
        'scan',
        fixture,
        '--language',
        'golang',
        '--checkerIds',
        checkerId,
        '--uastSDKPath',
        binary,
        '--report',
        report,
      ]
      if (configured) args.push('--ruleConfigFile', configuredRulePath)
      const logFile = path.join(fixture, configured ? 'configured-cli.log' : 'fallback-cli.log')
      const log = fs.openSync(logFile, 'w')
      let result: ReturnType<typeof spawnSync>
      try {
        result = spawnSync(process.execPath, args, { cwd: root, timeout: 180000, stdio: ['ignore', log, log] })
      } finally {
        fs.closeSync(log)
      }
      const output = fs.readFileSync(logFile, 'utf8')
      assert.ifError(result.error)
      assert.strictEqual(result.status, 0, output)
      assert.ok(
        !/Error occured in:|ERROR occurred|Failed to load checker/.test(output),
        'CLI must not swallow checker failures'
      )
      return JSON.parse(fs.readFileSync(path.join(report, 'report.sarif'), 'utf8'))
    }
    const builtin = run(false)
    const configured = run(true)
    assert.strictEqual(builtin.version, '2.1.0')
    assert.deepStrictEqual(configured, builtin)
    const results = builtin.runs.flatMap((run: any) => run.results)
    const expected = cases.filter((test) => !test.safe && !test.noSink)
    assert.strictEqual(results.length, expected.length)
    const found = new Set<string>()
    for (const result of results) {
      const line = result.locations[0].physicalLocation.region.startLine
      const test = expectedLines.get(String(line))
      assert.ok(test && !test.safe && !test.noSink, `unexpected finding at line ${line}`)
      assert.deepStrictEqual(result.sinkInfo.sinkAttribute, [test!.cwe])
      assert.ok(result.message.text.includes(test!.cwe))
      assert.ok(result.codeFlows[0].threadFlows[0].locations.length >= 2)
      for (const step of result.codeFlows[0].threadFlows[0].locations) {
        assert.ok(step.location.physicalLocation.artifactLocation.uri)
        assert.ok(step.location.physicalLocation.region.startLine > 0)
      }
      assert.ok(!found.has(test!.name), `duplicate finding for ${test!.name}`)
      found.add(test!.name)
    }
    assert.deepStrictEqual([...found].sort(), expected.map((test) => test.name).sort())
  })
})
