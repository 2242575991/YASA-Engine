import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { after, before, describe, it } from 'mocha'

type Language = 'go' | 'python' | 'java' | 'javascript'
type Kind = 'source' | 'sink' | 'sanitizer'
type Rule = {
  fsig?: string
  path?: string
  calleeType?: string
  scopeFile?: string
  scopeFunc?: string
  args?: string[]
  argNum?: number
  attribute?: string
  sanitizerIds?: string[]
  id?: string
  sanitizerType?: string
  sanitizerScenario?: string
}
type Pack = {
  checkerIds: string[]
  sources: Record<string, Rule[]>
  sinks: { FuncCallTaintSink: Rule[] }
  sanitizers: Rule[]
  entrypoints?: { filePath: string; functionName: string; packageName?: string }[]
}
type SourceCase = { name: string; expression: string }
type SinkCase = { name: string; call: (value: string) => string }
type SanitizerCase = { id: string; expression: (value: string) => string; sink: string; wrongSink: string }
type Case = { name: string; body: string; sink?: string; sanitizer?: string; clean?: boolean }
type Finding = {
  sinkInfo: { sinkRule: string; sinkAttribute: string[] }
  matchedSanitizerTags?: string
  locations: { physicalLocation: { artifactLocation: { uri: string }; region: { startLine: number } } }[]
  codeFlows: {
    threadFlows: { locations: { location: { physicalLocation: { region: { snippet: { text: string } } } } }[] }[]
  }[]
}

const root = path.resolve(__dirname, '../..')
const Config = require('../../src/config')
const settings = {
  go: { file: 'go_cloud', checker: 'taint_flow_go_input', counts: [4, 9, 3] },
  python: { file: 'python_cloud', checker: 'taint_flow_python_input', counts: [3, 9, 3] },
  java: { file: 'java_enterprise', checker: 'taint_flow_java_input', counts: [3, 9, 3] },
  javascript: { file: 'js_cloud', checker: 'taint_flow_js_input', counts: [3, 8, 3] },
} as const
const languages = Object.keys(settings) as Language[]

// Portable identities from PR4 1ca2046, PR29 96f1544 and PR36 cfba1ef.
// Every JSON in available reference directories is additionally audited live.
const previousExtensions: string[] = [
  'sanitizer:DOMPurify.sanitize',
  'sanitizer:Number',
  'sanitizer:Pattern.quote',
  'sanitizer:RegExp.escape',
  'sanitizer:_.escape',
  'sanitizer:basename',
  'sanitizer:e',
  'sanitizer:encode',
  'sanitizer:encodeForHTML',
  'sanitizer:encodeURIComponent',
  'sanitizer:escapeHtml',
  'sanitizer:escapeshellarg',
  'sanitizer:forHtml',
  'sanitizer:he.encode',
  'sanitizer:html.escape',
  'sanitizer:htmlEscape',
  'sanitizer:htmlspecialchars',
  'sanitizer:intval',
  'sanitizer:markupsafe.escape',
  'sanitizer:parseInt',
  'sanitizer:path.basename',
  'sanitizer:re.escape',
  'sanitizer:shlex.quote',
  'sanitizer:validator.escape',
  'sink:Blade.render',
  'sink:DB.raw',
  'sink:DB.select',
  'sink:Function',
  'sink:Handlebars.SafeString',
  'sink:NextResponse.redirect',
  'sink:axios.get',
  'sink:axios.post',
  'sink:child_process.exec',
  'sink:child_process.execSync',
  'sink:child_process.spawn',
  'sink:command',
  'sink:compile',
  'sink:createNativeQuery',
  'sink:createTemplate',
  'sink:document.write',
  'sink:eval',
  'sink:evaluate',
  'sink:exec',
  'sink:executeQuery',
  'sink:executeStatement',
  'sink:fetch',
  'sink:file_put_contents',
  'sink:flask.make_response',
  'sink:flask.render_template_string',
  'sink:forName',
  'sink:fs.promises.readFile',
  'sink:fs.readFileSync',
  'sink:fs.writeFileSync',
  'sink:fs/promises.readFile',
  'sink:getForObject',
  'sink:globalThis.RegExp',
  'sink:got.get',
  'sink:header',
  'sink:http.get',
  'sink:http.request',
  'sink:httpx.get',
  'sink:jinja2.Template',
  'sink:knex.raw',
  'sink:knex.schema.raw',
  'sink:loadAs',
  'sink:move_uploaded_file',
  'sink:mysqli_query',
  'sink:next/navigation.redirect',
  'sink:next/server.NextResponse.redirect',
  'sink:openConnection',
  'sink:pickle.load',
  'sink:preg_replace',
  'sink:print',
  'sink:printf',
  'sink:println',
  'sink:prisma.$executeRawUnsafe',
  'sink:prisma.$queryRawUnsafe',
  'sink:re.compile',
  'sink:readAllBytes',
  'sink:requestAsync',
  'sink:res.redirect',
  'sink:res.send',
  'sink:sendRedirect',
  'sink:sequelize.query',
  'sink:setContent',
  'sink:setHeader',
  'sink:simplexml_load_string',
  'sink:sqlalchemy.text',
  'sink:subprocess.check_output',
  'sink:subprocess.getoutput',
  'sink:system',
  'sink:undici.request',
  'sink:unlink',
  'sink:unserialize',
  'sink:uri',
  'sink:url',
  'sink:vm.compileFunction',
  'sink:vm.runInNewContext',
  'sink:vm.runInThisContext',
  'sink:whereRaw',
  'sink:write',
  'sink:yaml.unsafe_load',
  'source:Request.cookie',
  'source:Request.header',
  'source:Request.input',
  'source:Request.query',
  'source:_COOKIE',
  'source:_FILES',
  'source:_SERVER',
  'source:ctx.request.body',
  'source:ctx.request.querystring',
  'source:getArgument',
  'source:getFirst',
  'source:getHeaders',
  'source:getOriginalFilename',
  'source:getQueryParams',
  'source:getValue',
  'source:next/headers.cookies',
  'source:next/headers.headers',
  'source:request.body',
  'source:request.cookies',
  'source:request.getContent',
  'source:request.getPayload',
  'source:request.get_data',
  'source:request.get_signed_cookie',
  'source:request.headers.get',
  'source:request.nextUrl.searchParams',
  'source:request.params',
  'source:request.query',
  'source:request.query_params.get',
  'source:request.raw.url',
  'source:searchParams.get',
  'source:uri',
]

const references = [
  { env: 'YASA_BASELINE_ROOT', directory: 'worktrees/baseline', files: [] as string[] },
  { env: 'YASA_PR4_ROOT', directory: 'worktrees-wave2/pr4', files: ['rule_config_nextjs.json'] },
  {
    env: 'YASA_PR29_ROOT',
    directory: 'worktrees-wave12/pr29',
    files: [
      'rule_config_java_spring_security_ext.json',
      'rule_config_js_web_security_ext.json',
      'rule_config_php_framework_security_ext.json',
    ],
  },
  {
    env: 'YASA_PR36_ROOT',
    directory: 'worktrees-wave14/pr36',
    files: [
      'rule_config_python_web_security_ext2.json',
      'rule_config_java_cloud_security_ext2.json',
      'rule_config_js_modern_security_ext2.json',
      'rule_config_php_modern_security_ext2.json',
    ],
  },
]

const sources: Record<Language, SourceCase[]> = {
  go: [
    { name: 'PathValue', expression: 'request.PathValue("input")' },
    { name: 'QueryParam', expression: 'context.QueryParam("input")' },
    { name: 'Queries', expression: 'context.Queries()' },
    { name: 'GetReqHeaders', expression: 'context.GetReqHeaders()' },
  ],
  python: [
    { name: 'request.META.get', expression: 'request.META.get("HTTP_X_INPUT")' },
    { name: 'request.COOKIES.get', expression: 'request.COOKIES.get("input")' },
    { name: 'request.match_info.get', expression: 'request.match_info.get("input")' },
  ],
  java: [
    { name: 'getPathInfo', expression: 'request.getPathInfo()' },
    { name: 'getCookies', expression: 'request.getCookies()[0].getValue()' },
    {
      name: 'getMessageContext',
      expression: '(String) webService.getMessageContext().get("javax.xml.ws.http.request.querystring")',
    },
  ],
  javascript: [
    { name: 'request.payload', expression: 'request.payload.input' },
    { name: 'args.input', expression: 'args.input' },
    { name: 'event.data', expression: 'event.data' },
  ],
}

const sinks: Record<Language, SinkCase[]> = {
  go: [], // Go is verified through the real typed source/sink/sanitizer matchers below.
  python: [
    { name: 'aiohttp.ClientSession.get', call: (v) => `aiohttp.ClientSession().get(${v})` },
    { name: 'lxml.etree.fromstring', call: (v) => `lxml.etree.fromstring(${v})` },
    { name: 'tarfile.TarFile.extractall', call: (v) => `tarfile.TarFile("fixed.tar").extractall(${v})` },
    { name: 'zipfile.ZipFile.extractall', call: (v) => `zipfile.ZipFile("fixed.zip").extractall(${v})` },
    { name: 'shutil.rmtree', call: (v) => `shutil.rmtree(${v})` },
    { name: 'importlib.import_module', call: (v) => `importlib.import_module(${v})` },
    { name: 'django.utils.safestring.mark_safe', call: (v) => `django.utils.safestring.mark_safe(${v})` },
    { name: 'xml.dom.minidom.parseString', call: (v) => `xml.dom.minidom.parseString(${v})` },
    { name: 'mako.template.Template', call: (v) => `mako.template.Template(${v})` },
  ],
  java: [
    { name: 'delete', call: (v) => `Files.delete(Path.of(${v}));` },
    { name: 'readString', call: (v) => `Files.readString(Path.of(${v}));` },
    { name: 'loadClass', call: (v) => `loader.loadClass(${v});` },
    { name: 'getForEntity', call: (v) => `client.getForEntity(${v}, String.class);` },
    { name: 'lookup', call: (v) => `naming.lookup(${v});` },
    { name: 'search', call: (v) => `directory.search("dc=example", "(uid=" + ${v} + ")", controls);` },
    { name: 'invoke', call: (v) => `method.invoke(target, new Object[] { ${v} });` },
    { name: 'mergeTemplate', call: (v) => `velocity.mergeTemplate(${v}, "UTF-8", velocityContext, writer);` },
    { name: 'append', call: (v) => `writer.append(${v});` },
  ],
  javascript: [
    { name: 'fs.promises.writeFile', call: (v) => `fs.promises.writeFile(${v}, "fixed-content");` },
    { name: 'fs.promises.unlink', call: (v) => `fs.promises.unlink(${v});` },
    { name: 'axios.request', call: (v) => `axios.request({ url: ${v}, method: "GET" });` },
    { name: 'pug.render', call: (v) => `pug.render(${v});` },
    { name: 'lodash.template', call: (v) => `lodash.template(${v});` },
    { name: 'child_process.execFileSync', call: (v) => `child_process.execFileSync(${v}, ["--version"]);` },
    { name: 'mssql.Request.batch', call: (v) => `new mssql.Request().batch(${v});` },
    { name: 'reply.send', call: (v) => `reply.type("text/html"); reply.send(${v});` },
  ],
}

const sanitizers: Record<Exclude<Language, 'go'>, SanitizerCase[]> = {
  python: [
    {
      id: 'ext3.python.html',
      expression: (v) => `django.utils.html.escape(${v})`,
      sink: 'django.utils.safestring.mark_safe',
      wrongSink: 'mako.template.Template',
    },
    {
      id: 'ext3.python.bleach',
      expression: (v) => `bleach.clean(${v})`,
      sink: 'django.utils.safestring.mark_safe',
      wrongSink: 'mako.template.Template',
    },
    {
      id: 'ext3.python.xml-text',
      expression: (v) => `xml.sax.saxutils.escape(${v})`,
      sink: 'django.utils.safestring.mark_safe',
      wrongSink: 'mako.template.Template',
    },
  ],
  java: [
    {
      id: 'ext3.java.ldap',
      expression: (v) => `LdapEncoder.filterEncode(${v})`,
      sink: 'search',
      wrongSink: 'loadClass',
    },
    {
      id: 'ext3.java.html-content',
      expression: (v) => `Encode.forHtmlContent(${v})`,
      sink: 'append',
      wrongSink: 'loadClass',
    },
    {
      id: 'ext3.java.html4',
      expression: (v) => `StringEscapeUtils.escapeHtml4(${v})`,
      sink: 'append',
      wrongSink: 'loadClass',
    },
  ],
  javascript: [
    {
      id: 'ext3.js.sanitize-html',
      expression: (v) => `sanitizeHtml(${v})`,
      sink: 'reply.send',
      wrongSink: 'pug.render',
    },
    { id: 'ext3.js.xss', expression: (v) => `xss(${v})`, sink: 'reply.send', wrongSink: 'pug.render' },
    {
      id: 'ext3.js.entities',
      expression: (v) => `entities.escapeText(${v})`,
      sink: 'reply.send',
      wrongSink: 'pug.render',
    },
  ],
}

function packPath(language: Language): string {
  return path.join(root, `resource/example-rule-config/rule_config_${settings[language].file}_security_ext3.json`)
}

function readPack(language: Language): Pack[] {
  return JSON.parse(fs.readFileSync(packPath(language), 'utf8'))
}

function entries(
  pack: Omit<Pack, 'sanitizers'> & { sanitizers?: Rule[] | Record<string, Rule[]> }
): { kind: Kind; rule: Rule }[] {
  return [
    ...Object.values(pack.sources ?? {})
      .flat()
      .map((rule) => ({ kind: 'source' as const, rule })),
    ...Object.values(pack.sinks ?? {})
      .flat()
      .map((rule) => ({ kind: 'sink' as const, rule })),
    ...(Array.isArray(pack.sanitizers) ? pack.sanitizers : Object.values(pack.sanitizers ?? {}).flat()).map((rule) => ({
      kind: 'sanitizer' as const,
      rule,
    })),
  ]
}

function identity(kind: Kind, rule: Rule): string {
  return `${kind}:${rule.fsig ?? rule.path}`
}

function directoryIdentities(directory: string, files?: string[]): string[] {
  const additions = new Set(languages.map((language) => path.basename(packPath(language))))
  return (files ?? fs.readdirSync(directory).filter((name) => name.endsWith('.json') && !additions.has(name))).flatMap(
    (file) => {
      const data = JSON.parse(fs.readFileSync(path.join(directory, file), 'utf8'))
      return (Array.isArray(data) ? data : [data]).flatMap((pack) =>
        entries(pack)
          .filter(({ rule }) => rule.fsig || rule.path)
          .map(({ kind, rule }) => identity(kind, rule))
      )
    }
  )
}

function call(language: Exclude<Language, 'go'>, name: string, value: string): string {
  const selected = sinks[language].find((sink) => sink.name === name)
  assert.ok(selected, `missing ${language} fixture for ${name}`)
  return selected.call(value)
}

function cases(language: Exclude<Language, 'go'>): Case[] {
  const declare = (expression: string) =>
    language === 'python'
      ? `input = ${expression}`
      : language === 'java'
        ? `String input = ${expression};`
        : `const input = ${expression};`
  const declared = declare(sources[language][0].expression)
  const matrix: Case[] = [
    ...sources[language].map((source, i) => ({
      name: `Source${i}`,
      body: `${declare(source.expression)}\n${call(language, sinks[language][0].name, 'input')}`,
      sink: sinks[language][0].name,
    })),
    ...sinks[language].flatMap((sink, i) => [
      { name: `Sink${i}`, body: `${declared}\n${sink.call('input')}`, sink: sink.name },
      { name: `Constant${i}`, body: `${declared}\n${sink.call('"fixed-example"')}`, clean: true },
    ]),
    ...sanitizers[language].flatMap((sanitizer, i) => [
      {
        name: `Sanitized${i}`,
        body: `${declared}\n${call(language, sanitizer.sink, sanitizer.expression('input'))}`,
        sink: sanitizer.sink,
        sanitizer: sanitizer.id,
      },
      {
        name: `WrongContext${i}`,
        body: `${declared}\n${call(language, sanitizer.wrongSink, sanitizer.expression('input'))}`,
        sink: sanitizer.wrongSink,
      },
      {
        name: `IgnoredReturn${i}`,
        body: `${declared}\n${sanitizer.expression('input')}${language === 'python' ? '' : ';'}\n${call(language, sanitizer.sink, 'input')}`,
        sink: sanitizer.sink,
      },
    ]),
  ]
  if (language === 'python') {
    matrix.push({ name: 'SafeXML', body: `${declared}\ndefusedxml.ElementTree.fromstring(input)`, clean: true })
    matrix.push({
      name: 'CustomOptions',
      body: `${declared}\ndjango.utils.safestring.mark_safe(bleach.clean(input, tags=["em"]))`,
      sink: 'django.utils.safestring.mark_safe',
    })
  }
  if (language === 'javascript') {
    matrix.push({
      name: 'CustomOptions',
      body: `${declared}\n${call(language, 'reply.send', 'sanitizeHtml(input, { allowedTags: ["em"] })')}`,
      sink: 'reply.send',
    })
    matrix.push({
      name: 'UnselectedArgument',
      body: `${declared}\nfs.promises.writeFile("fixed-example", input);`,
      clean: true,
    })
  }
  if (language === 'java')
    matrix.push({
      name: 'UnselectedArgument',
      body: `${declared}\nmethod.invoke(input, new Object[] { "fixed-example" });`,
      clean: true,
    })
  return matrix
}

function fixture(language: Exclude<Language, 'go'>, name: string, body: string, extension: string): string {
  if (language === 'python')
    return `import aiohttp, lxml.etree, tarfile, zipfile, shutil, importlib, django.utils.safestring, django.utils.html, xml.dom.minidom, xml.sax.saxutils, mako.template, bleach, defusedxml.ElementTree\ndef run(request):\n${body
      .split('\n')
      .map((line) => `    ${line}`)
      .join('\n')}\n`
  if (language === 'javascript')
    return `const fs = require('fs');
const axios = require('axios');
const pug = require('pug');
const lodash = require('lodash');
const child_process = require('child_process');
const mssql = require('mssql');
const sanitizeHtml = require('sanitize-html');
const xss = require('xss');
const entities = require('entities');
function run(request${extension === 'ts' ? ': any' : ''}, args${extension === 'ts' ? ': any' : ''}, event${extension === 'ts' ? ': any' : ''}, reply${extension === 'ts' ? ': any' : ''}) {
${body}
}
module.exports = { run };\n`
  return `package ext3;
import javax.servlet.http.HttpServletRequest;
import javax.xml.ws.WebServiceContext;
import java.nio.file.Files;
import java.nio.file.Path;
import java.lang.ClassLoader;
import java.lang.reflect.Method;
import javax.naming.InitialContext;
import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import org.springframework.web.client.RestTemplate;
import org.apache.velocity.app.VelocityEngine;
import org.apache.velocity.VelocityContext;
import javax.servlet.jsp.JspWriter;
import org.springframework.ldap.support.LdapEncoder;
import org.owasp.encoder.Encode;
import org.apache.commons.text.StringEscapeUtils;
public class ${name} {
  public static void run(HttpServletRequest request, WebServiceContext webService,
    ClassLoader loader, RestTemplate client, InitialContext naming, DirContext directory,
    SearchControls controls, Method method, Object target, VelocityEngine velocity,
    VelocityContext velocityContext, JspWriter writer) throws Exception {
${body}
  }
}\n`
}

// Hand-built UAST values exercise production matching; they are not a Go parser.
function identifier(name: string): any {
  return { type: 'Identifier', name }
}

function memberPath(name: string): any {
  return name
    .split('.')
    .reduce(
      (object: any, segment) =>
        object ? { type: 'MemberAccess', object, property: identifier(segment) } : identifier(segment),
      undefined
    )
}

function invocation(rule: Rule, wrongType = false): { node: any; closure: any } {
  const callee = rule.calleeType
    ? { type: 'MemberAccess', object: identifier('receiver'), property: identifier(rule.fsig!) }
    : memberPath(rule.fsig!)
  const type = identifier(wrongType ? 'unrelated.Type' : rule.calleeType || '')
  return {
    node: {
      type: 'CallExpression',
      callee,
      arguments: [],
      loc: { sourcefile: 'Matcher.go', start: { line: 1 }, end: { line: 1 } },
    },
    closure: {
      sid: rule.fsig,
      qid: `fixture.${rule.calleeType}.${rule.fsig}`,
      property: identifier(rule.fsig!),
      object: { rtype: { definiteType: type } },
      rtype: { definiteType: type },
    },
  }
}

describe('Extended framework RuleConfigs batch 3', function () {
  this.timeout(480000)
  let tempRoot: string
  let Rules: any
  let Checker: any
  let SanitizerChecker: any
  let SinkUtil: any
  let SourceUtil: any
  let SymbolValue: any
  let savedConfig: Record<string, unknown>
  let savedRules: unknown[]
  let savedReady: boolean
  let savedSanitizers: unknown
  let savedMatches: Map<unknown, unknown>
  let savedSourceCount: number
  let savedSinkCount: number
  let prior: Set<string>

  before(() => {
    fs.mkdirSync(path.join(root, 'report'), { recursive: true })
    tempRoot = fs.mkdtempSync(path.join(root, 'report/ext3-'))
    savedConfig = { ...Config }
    Config.logDir = path.join(tempRoot, 'loader-logs/yasa')
    Config.logLevel = 'error'
    Rules = require('../../src/checker/common/rules-basic-handler')
    Checker = require('../../src/checker/common/checker')
    SanitizerChecker = require('../../src/checker/sanitizer/sanitizer-checker')
    SinkUtil = require('../../src/checker/taint/common-kit/sink-util')
    SourceUtil = require('../../src/checker/taint/common-kit/source-util')
    SymbolValue = require('../../src/engine/analyzer/common/value/symbolic').SymbolValue
    savedRules = [...Rules.getRules()]
    savedReady = Rules.getPreprocessReady()
    savedSanitizers = SanitizerChecker.sanitizerMap
    savedMatches = new Map(SanitizerChecker.matchSanitizerResultMap)
    savedSourceCount = SourceUtil.getMarkedSourceCount()
    savedSinkCount = SinkUtil.getMatchedSinkCount()
    prior = new Set([...directoryIdentities(path.join(root, 'resource/example-rule-config')), ...previousExtensions])
    for (const reference of references) {
      const checkout = process.env[reference.env] || path.resolve(root, '../..', reference.directory)
      const directory = path.join(checkout, 'resource/example-rule-config')
      if (process.env[reference.env]) assert.ok(fs.existsSync(directory), `missing explicit ${reference.env}`)
      if (fs.existsSync(directory)) for (const id of directoryIdentities(directory)) prior.add(id)
    }
  })

  after(() => {
    if (Rules) {
      Rules.getRules().splice(0, Rules.getRules().length, ...savedRules)
      Rules.setPreprocessReady(savedReady)
    }
    if (SanitizerChecker) {
      SanitizerChecker.sanitizerMap = savedSanitizers
      SanitizerChecker.matchSanitizerResultMap.clear()
      for (const [key, value] of savedMatches) SanitizerChecker.matchSanitizerResultMap.set(key, value)
    }
    if (SourceUtil) {
      SourceUtil.resetMarkedSourceCount()
      SourceUtil.addMarkedSourceCount(savedSourceCount)
    }
    if (SinkUtil) {
      SinkUtil.resetMatchedSinkCount()
      SinkUtil.addMatchedSinkCount(savedSinkCount)
    }
    if (savedConfig) {
      for (const key of Object.keys(Config)) if (!(key in savedConfig)) delete Config[key]
      Object.assign(Config, savedConfig)
    }
    if (tempRoot && !process.env.YASA_KEEP_EXT3_REPORTS) {
      assert.strictEqual(path.dirname(path.resolve(tempRoot)), path.join(root, 'report'))
      assert.ok(path.basename(tempRoot).startsWith('ext3-'))
      fs.rmSync(tempRoot, { recursive: true, force: true })
    }
  })

  it('contains exactly 60 globally distinct kind/fsig or source/path identities', () => {
    const ids = languages.flatMap((language) =>
      entries(readPack(language)[0]).map(({ kind, rule }) => identity(kind, rule))
    )
    assert.strictEqual(ids.length, 60)
    assert.strictEqual(new Set(ids).size, 60)
  })

  it('pins all PR4/PR29/PR36 extension identities and agrees with available live historical packs', () => {
    assert.strictEqual(previousExtensions.length, 133)
    assert.strictEqual(new Set(previousExtensions).size, 133)
    const live: string[] = []
    let available = 0
    for (const reference of references.filter((reference) => reference.files.length > 0)) {
      const directory = path.join(
        process.env[reference.env] || path.resolve(root, '../..', reference.directory),
        'resource/example-rule-config'
      )
      if (fs.existsSync(directory)) {
        live.push(...directoryIdentities(directory, reference.files))
        available++
      }
    }
    for (const id of live) assert.ok(previousExtensions.includes(id), `unrecorded historical rule ${id}`)
    if (available === 3) assert.deepStrictEqual([...new Set(live)].sort(), [...previousExtensions].sort())
  })

  for (const language of languages) {
    describe(language, () => {
      const pack = readPack(language)[0]
      const all = entries(pack)
      before(() => {
        Config.ruleConfigFile = packPath(language)
        Rules.initRules()
        Rules.setPreprocessReady(true)
        SanitizerChecker.sanitizerMap = undefined
        SanitizerChecker.matchSanitizerResultMap.clear()
      })

      it('uses the strict supported pack shape and exact category counts', () => {
        assert.strictEqual(readPack(language).length, 1)
        assert.deepStrictEqual(Object.keys(pack).sort(), ['checkerIds', 'sanitizers', 'sinks', 'sources'])
        assert.deepStrictEqual(pack.checkerIds, [settings[language].checker])
        assert.deepStrictEqual(Object.keys(pack.sources), [
          language === 'javascript' ? 'TaintSource' : 'FuncCallReturnValueTaintSource',
        ])
        assert.deepStrictEqual(Object.keys(pack.sinks), ['FuncCallTaintSink'])
        assert.deepStrictEqual(
          ['source', 'sink', 'sanitizer'].map((kind) => all.filter((entry) => entry.kind === kind).length),
          [...settings[language].counts]
        )
        assert.deepStrictEqual(
          all.filter((entry) => entry.kind === 'source').map(({ rule }) => rule.fsig ?? rule.path),
          sources[language].map((source) => source.name)
        )
        if (language !== 'go') {
          assert.deepStrictEqual(
            pack.sinks.FuncCallTaintSink.map((rule) => rule.fsig),
            sinks[language].map((sink) => sink.name)
          )
          assert.deepStrictEqual(
            pack.sanitizers.map((rule) => rule.id),
            sanitizers[language].map((sanitizer) => sanitizer.id)
          )
        }
      })

      for (const { kind, rule } of all) {
        const id = identity(kind, rule)
        it(`validates the complete schema of ${id}`, () => {
          const keys =
            kind === 'source'
              ? [rule.path ? 'path' : 'fsig', 'scopeFile', 'scopeFunc']
              : kind === 'sink'
                ? ['fsig', 'args', 'attribute']
                : ['id', 'sanitizerType', 'sanitizerScenario', 'fsig', 'args']
          if ('calleeType' in rule) {
            keys.push('calleeType')
            assert.ok(typeof rule.calleeType === 'string' && rule.calleeType.length > 0)
          }
          if ('sanitizerIds' in rule) keys.push('sanitizerIds')
          if ('argNum' in rule) {
            keys.push('argNum')
            assert.strictEqual(rule.argNum, 1)
          }
          assert.deepStrictEqual(Object.keys(rule).sort(), keys.sort())
          assert.ok(typeof (rule.fsig ?? rule.path) === 'string' && (rule.fsig ?? rule.path)!.length > 0)
          if (kind === 'source') {
            assert.strictEqual(rule.scopeFile, 'all')
            assert.strictEqual(rule.scopeFunc, 'all')
          } else {
            assert.ok(Array.isArray(rule.args) && rule.args.length > 0)
            assert.ok(rule.args!.every((arg) => typeof arg === 'string' && /^\d+$/.test(arg)))
            assert.strictEqual(new Set(rule.args).size, rule.args!.length)
          }
          if (kind === 'sink') {
            assert.ok(rule.attribute && typeof rule.attribute === 'string')
            for (const sanitizerId of rule.sanitizerIds ?? [])
              assert.strictEqual(pack.sanitizers.filter((sanitizer) => sanitizer.id === sanitizerId).length, 1)
          }
          if (kind === 'sanitizer') {
            assert.ok(rule.id?.startsWith(`ext3.${language === 'javascript' ? 'js' : language}.`))
            assert.strictEqual(rule.sanitizerType, 'FunctionCallSanitizer')
            assert.strictEqual(rule.sanitizerScenario, 'SANITIZER.FILTER_BY_FUNCTIONCALL')
            assert.deepStrictEqual(rule.args, ['0'])
            assert.ok(pack.sinks.FuncCallTaintSink.some((sink) => sink.sanitizerIds?.includes(rule.id!)))
          }
        })

        it(`has no baseline/PR4/PR29/PR36 or cross-language batch-3 duplicate for ${id}`, () => {
          assert.ok(!prior.has(id), `duplicate ${id}`)
          assert.strictEqual(
            languages
              .flatMap((other) => entries(readPack(other)[0]))
              .filter((entry) => identity(entry.kind, entry.rule) === id).length,
            1
          )
        })

        it(`loads ${id} unchanged through RulesBasicHandler and CheckerBase`, () => {
          const checker = new Checker(undefined, settings[language].checker)
          assert.deepStrictEqual(Rules.getRules(), [pack])
          assert.deepStrictEqual(checker.checkerRuleConfigContent, pack)
          assert.ok(
            entries(checker.checkerRuleConfigContent).some(
              (entry) => entry.kind === kind && JSON.stringify(entry.rule) === JSON.stringify(rule)
            )
          )
          assert.deepStrictEqual(SanitizerChecker.findAllSanitizers(), pack.sanitizers)
          if (kind === 'sink')
            assert.deepStrictEqual(
              SanitizerChecker.findSanitizerByIds(rule.sanitizerIds),
              pack.sanitizers.filter((sanitizer) => rule.sanitizerIds?.includes(sanitizer.id!))
            )
        })

        it(`matches ${id} and applies its actual argument selector with negative controls`, () => {
          if (kind === 'source') {
            const segments = (rule.fsig ?? rule.path)!.split('.')
            assert.strictEqual(
              Rules.matchField(memberPath(rule.fsig ?? rule.path!), segments, segments.length - 1),
              true
            )
            assert.strictEqual(
              Rules.matchField(memberPath(`${rule.fsig ?? rule.path}Unrelated`), segments, segments.length - 1),
              false
            )
            assert.deepStrictEqual(Rules.prepareArgs({ callArgs: { args: [] } }, undefined, rule), [])
            return
          }
          const values = [{ sid: 'zero' }, { sid: 'one' }, { sid: 'two' }]
          const callInfo = { callArgs: { args: values.map((value, index) => ({ value, index, kind: 'positional' })) } }
          assert.deepStrictEqual(
            Rules.prepareArgs(callInfo, undefined, rule),
            rule.args!.map((index) => values[Number(index)])
          )
          assert.deepStrictEqual(Rules.prepareArgs({ callArgs: { args: [] } }, undefined, rule), [])
          const { node, closure } = invocation(rule)
          const selectedInfo = rule.argNum === 1 ? { callArgs: { args: [{ value: values[0], index: 0 }] } } : callInfo
          const matches = rule.calleeType
            ? SinkUtil.matchSinkAtFuncCallWithCalleeType(node, closure, [rule], {}, selectedInfo)
            : SinkUtil.matchSinkAtFuncCall(node, closure, [rule], selectedInfo)
          assert.deepStrictEqual(matches, [rule])
          node.callee = memberPath('unrelated.differentFunction')
          assert.deepStrictEqual(SinkUtil.matchSinkAtFuncCall(node, {}, [rule], selectedInfo), [])
          if (rule.calleeType) {
            const wrong = invocation(rule, true)
            wrong.closure.qid = 'unrelated.Type.differentFunction'
            assert.deepStrictEqual(
              SinkUtil.matchSinkAtFuncCallWithCalleeType(wrong.node, wrong.closure, [rule], {}, selectedInfo),
              []
            )
          }
          if (rule.argNum === 1)
            assert.deepStrictEqual(
              SanitizerChecker.findMatchedSanitizerOfFunctionCall(
                [rule],
                invocation(rule).node,
                invocation(rule).closure,
                {},
                callInfo,
                true
              ),
              []
            )
        })
      }

      if (language === 'go') {
        describe('production Go matcher boundaries without a Go parser', () => {
          for (const rule of pack.sources.FuncCallReturnValueTaintSource) {
            it(`marks the real ${rule.calleeType}.${rule.fsig} return and rejects an unrelated receiver`, () => {
              const TaintChecker = require('../../src/checker/taint/taint-checker')
              const checker = new TaintChecker(undefined, settings.go.checker)
              checker.addSourceTagForcheckerRuleConfigContent('GO_INPUT', checker.checkerRuleConfigContent)
              const loaded = checker.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource
              for (const wrongType of [false, true]) {
                const { node, closure } = invocation(rule, wrongType)
                const value = new SymbolValue('fixture', { sid: 'input', name: 'input', type: 'Identifier' })
                SourceUtil.introduceTaintAtFuncCallReturnValue(closure, node, value, loaded)
                assert.strictEqual(value.taint.containsTag('GO_INPUT'), !wrongType)
                assert.strictEqual(value.taint.hasTraces(), !wrongType)
              }
            })
          }
          for (const rule of pack.sanitizers) {
            it(`annotates only the returned value of ${rule.fsig} and keeps unrelated contexts unmitigated`, () => {
              const { node, closure } = invocation(rule)
              const input = new SymbolValue('fixture', { sid: 'input', name: 'input', type: 'Identifier' })
              const returned = new SymbolValue('fixture', { sid: 'returned', name: 'returned', type: 'Identifier' })
              input.taint.addTag('GO_INPUT')
              returned.taint.addTag('GO_INPUT')
              SanitizerChecker.checkAddOrDeleteFunctionCallSanitizer(
                pack.sanitizers,
                node,
                closure,
                returned,
                { callArgs: { args: [{ value: input, index: 0 }] } },
                {},
                []
              )
              const tags = returned.taint.getSanitizerTags()
              assert.strictEqual(tags.length, 1)
              assert.strictEqual(input.taint.getSanitizerTags().length, 0)
              const associated = pack.sinks.FuncCallTaintSink.find((sink) => sink.sanitizerIds?.includes(rule.id!))!
              const unrelated = pack.sinks.FuncCallTaintSink.find((sink) => !sink.sanitizerIds?.includes(rule.id!))!
              assert.strictEqual(
                SanitizerChecker.findMatchedSanitizerTag(
                  SanitizerChecker.findSanitizerByIds(associated.sanitizerIds),
                  tags
                ).length,
                1
              )
              assert.strictEqual(
                SanitizerChecker.findMatchedSanitizerTag(
                  SanitizerChecker.findSanitizerByIds(unrelated.sanitizerIds),
                  tags
                ).length,
                0
              )
              assert.strictEqual(returned.taint.containsTag('GO_INPUT'), true)
            })
          }
        })
        return
      }

      for (const extension of language === 'javascript' ? ['js', 'ts'] : [language === 'java' ? 'java' : 'py']) {
        describe(`real ${extension} analyzer CLI and SARIF`, () => {
          const matrix = cases(language)
          let findings: Finding[]
          let noSourceFindings: Finding[]
          let cliRuns = 0

          before(() => {
            const directory = path.join(tempRoot, extension)
            const project = path.join(directory, 'project')
            fs.mkdirSync(project, { recursive: true })
            const configured = readPack(language)
            configured[0].entrypoints = matrix.map((testCase) => {
              const filename = `${testCase.name}.${extension}`
              fs.writeFileSync(path.join(project, filename), fixture(language, testCase.name, testCase.body, extension))
              return {
                filePath: language === 'java' ? '' : language === 'python' ? `/${filename}` : filename,
                functionName: 'run',
                ...(language === 'java' ? { packageName: `ext3.${testCase.name}` } : {}),
              }
            })

            function runCLI(label: string, rules: Pack[]): Finding[] {
              const output = path.join(directory, label)
              fs.mkdirSync(output, { recursive: true })
              const configFile = path.join(output, 'rules.json')
              const cliConfig = path.join(output, 'cli.json')
              fs.writeFileSync(configFile, JSON.stringify(rules))
              fs.writeFileSync(
                cliConfig,
                JSON.stringify({
                  language,
                  analyzer:
                    language === 'java'
                      ? 'JavaAnalyzer'
                      : language === 'python'
                        ? 'PythonAnalyzer'
                        : 'JavaScriptAnalyzer',
                  checkerIds: [settings[language].checker, 'sanitizer'],
                  checkerPackIds: [],
                  loadDefaultRule: false,
                  loadExternalRule: true,
                  logLevel: 'error',
                  logDir: path.join(output, 'logs/yasa'),
                  loadContextEnvironment: false,
                  saveContextEnvironment: false,
                  miniSaveContextEnvironment: false,
                  workerCount: 1,
                })
              )
              const args = [
                '--require',
                'tsx/cjs',
                path.join(root, 'src/main.ts'),
                '--configFilePath',
                cliConfig,
                '--ruleConfigFile',
                configFile,
                '--entrypointMode',
                'ONLY_CUSTOM',
                '--report',
                output,
                '--intermediate-dir',
                path.join(output, 'intermediate'),
                project,
              ]
              if (language === 'python') {
                const sdk = process.env.YASA_UAST_SDK_PATH || path.join(root, 'deps')
                assert.ok(
                  fs.existsSync(sdk),
                  'Python requires the real uast4py parser; set YASA_UAST_SDK_PATH on Linux/WSL (this gate never mocks or skips the parser)'
                )
                args.push('--uastSDKPath', sdk)
              }
              const result = spawnSync(process.execPath, args, {
                cwd: output,
                encoding: 'utf8',
                timeout: 210000,
                maxBuffer: 16 * 1024 * 1024,
                env: { ...process.env, NODE_OPTIONS: '--max-old-space-size=4096' },
              })
              const transcript = `${result.stdout ?? ''}\n${result.stderr ?? ''}`
              fs.writeFileSync(path.join(output, 'cli.log'), transcript)
              assert.ifError(result.error)
              assert.strictEqual(result.status, 0, transcript.slice(-12000))
              assert.ok(
                !/Error occurred|failed to parse|unmatched.*entrypoint|entrypoints?.*unmatched|EntryPoints are not found/i.test(
                  transcript
                ),
                transcript.slice(-12000)
              )
              const summaries = fs
                .readFileSync(path.join(output, 'yasa-diagnostics-log.txt'), 'utf8')
                .trim()
                .split('\n')
                .map((line) => JSON.parse(line))
                .filter((entry) => entry.log_key === 'scan_summary')
              assert.strictEqual(summaries.length, 1, 'missing completed CLI scan summary')
              const summary = JSON.parse(summaries[0].string3)
              assert.strictEqual(summary.entryPointCount, matrix.length, 'CLI dropped a configured fixture entrypoint')
              const report = path.join(output, 'report.sarif')
              // An empty run may omit SARIF, but must complete a nonempty scan.
              if (!fs.existsSync(report) && label === 'without-sources') {
                assert.strictEqual(summary.findingCount, 0)
                cliRuns++
                return []
              }
              assert.ok(fs.existsSync(report), `CLI did not produce SARIF: ${transcript.slice(-12000)}`)
              const sarif = JSON.parse(fs.readFileSync(report, 'utf8'))
              assert.strictEqual(sarif.version, '2.1.0')
              assert.strictEqual(sarif.runs.length, 1)
              assert.ok(Array.isArray(sarif.runs[0].results))
              cliRuns++
              return sarif.runs[0].results
            }

            findings = runCLI('production', configured)
            const withoutSources = JSON.parse(JSON.stringify(configured)) as Pack[]
            withoutSources[0].sources = {}
            noSourceFindings = runCLI('without-sources', withoutSources)
          })

          it('completes two independent CLI scans and detects nothing after source removal', () => {
            assert.strictEqual(cliRuns, 2)
            assert.deepStrictEqual(noSourceFindings, [])
          })

          for (const testCase of matrix) {
            it(`${testCase.name}: ${testCase.clean ? 'has zero SARIF findings' : testCase.sanitizer ? 'has the exact contextual sanitizer annotation' : 'reports the expected unmitigated flow'}`, () => {
              const filename = `${testCase.name}.${extension}`
              const matching = findings.filter(
                (finding) => path.basename(finding.locations[0].physicalLocation.artifactLocation.uri) === filename
              )
              if (testCase.clean) {
                assert.deepStrictEqual(matching, [], filename)
                return
              }
              assert.strictEqual(matching.length, 1, `${filename}: ${JSON.stringify(matching)}`)
              const finding = matching[0]
              assert.strictEqual(finding.sinkInfo.sinkRule, testCase.sink)
              assert.ok(finding.locations[0].physicalLocation.region.startLine > 0)
              assert.ok(finding.sinkInfo.sinkAttribute.length > 0)
              const tags = finding.matchedSanitizerTags ? JSON.parse(finding.matchedSanitizerTags) : []
              assert.deepStrictEqual(
                tags.map((tag: { id: string }) => tag.id),
                testCase.sanitizer ? [testCase.sanitizer] : []
              )
              assert.strictEqual(
                matching.filter(
                  (entry) => !entry.matchedSanitizerTags || JSON.parse(entry.matchedSanitizerTags).length === 0
                ).length,
                testCase.sanitizer ? 0 : 1
              )
              const snippets = finding.codeFlows
                .flatMap((flow) => flow.threadFlows)
                .flatMap((flow) => flow.locations)
                .map((step) => step.location.physicalLocation.region.snippet.text)
              assert.ok(
                snippets.some((text) => text.includes('input')),
                'missing source-to-sink trace'
              )
              assert.ok(snippets.length >= 2, 'missing real source and sink locations')
            })
          }

          it('accounts for every SARIF result and rejects any unexpected finding', () => {
            assert.strictEqual(findings.length, matrix.filter((testCase) => !testCase.clean).length)
            const expected = new Set(
              matrix.filter((testCase) => !testCase.clean).map((testCase) => `${testCase.name}.${extension}`)
            )
            for (const finding of findings)
              assert.ok(expected.has(path.basename(finding.locations[0].physicalLocation.artifactLocation.uri)))
          })
        })
      }
    })
  }
})
