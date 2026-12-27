import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { after, before, describe, it } from 'mocha'

type Language = 'python' | 'java' | 'javascript' | 'php'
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
  entrypoints?: { filePath?: string; functionName: string; packageName?: string }[]
}
type SourceCase = { name: string; expression: string }
type SinkCase = { name: string; call: (value: string) => string }
type SanitizerCase = { id: string; expression: (value: string) => string; sink: string; wrongSink: string }
type Case = { name: string; body: string; sink?: string; sanitizer?: string; clean?: boolean }
type Finding = {
  sinkInfo: { sinkRule: string; sinkAttribute: string[] }
  matchedSanitizerTags: string
  locations: { physicalLocation: { artifactLocation: { uri: string }; region: { startLine: number } } }[]
  codeFlows: {
    threadFlows: { locations: { location: { physicalLocation: { region: { snippet: { text: string } } } } }[] }[]
  }[]
}

const root = path.resolve(__dirname, '../..')
const Config = require('../../src/config')
const settings = {
  python: {
    file: 'python_web',
    checker: 'taint_flow_python_input',
    analyzer: 'PythonAnalyzer',
    ext: 'py',
    counts: [4, 10, 4],
  },
  java: {
    file: 'java_cloud',
    checker: 'taint_flow_java_input',
    analyzer: 'JavaAnalyzer',
    ext: 'java',
    counts: [3, 8, 3],
  },
  javascript: {
    file: 'js_modern',
    checker: 'taint_flow_js_input',
    analyzer: 'JavaScriptAnalyzer',
    ext: 'js',
    counts: [4, 7, 3],
  },
  php: { file: 'php_modern', checker: 'taint_flow_php_input', analyzer: 'PhpAnalyzer', ext: 'php', counts: [4, 8, 2] },
} as const
const languages = Object.keys(settings) as Language[]

// Identity snapshots from PR4 1ca2046 and PR29 96f1544. Baseline identities
// are read from the checkout. Available sibling worktrees are also audited live.
const previousExtensions: string[] = [
  'sanitizer:DOMPurify.sanitize',
  'sanitizer:Number',
  'sanitizer:basename',
  'sanitizer:encodeForHTML',
  'sanitizer:encodeURIComponent',
  'sanitizer:escapeshellarg',
  'sanitizer:htmlEscape',
  'sanitizer:htmlspecialchars',
  'sanitizer:intval',
  'sanitizer:parseInt',
  'sanitizer:path.basename',
  'sanitizer:validator.escape',
  'sink:Function',
  'sink:NextResponse.redirect',
  'sink:axios.get',
  'sink:axios.post',
  'sink:child_process.exec',
  'sink:child_process.execSync',
  'sink:child_process.spawn',
  'sink:command',
  'sink:document.write',
  'sink:eval',
  'sink:exec',
  'sink:executeQuery',
  'sink:fetch',
  'sink:file_put_contents',
  'sink:forName',
  'sink:fs.promises.readFile',
  'sink:fs.readFileSync',
  'sink:fs.writeFileSync',
  'sink:fs/promises.readFile',
  'sink:getForObject',
  'sink:header',
  'sink:http.get',
  'sink:http.request',
  'sink:knex.raw',
  'sink:move_uploaded_file',
  'sink:mysqli_query',
  'sink:next/navigation.redirect',
  'sink:next/server.NextResponse.redirect',
  'sink:openConnection',
  'sink:preg_replace',
  'sink:print',
  'sink:printf',
  'sink:prisma.$queryRawUnsafe',
  'sink:readAllBytes',
  'sink:res.redirect',
  'sink:res.send',
  'sink:sendRedirect',
  'sink:sequelize.query',
  'sink:simplexml_load_string',
  'sink:system',
  'sink:unlink',
  'sink:unserialize',
  'sink:vm.runInNewContext',
  'sink:vm.runInThisContext',
  'sink:write',
  'source:Request.input',
  'source:Request.query',
  'source:_COOKIE',
  'source:_FILES',
  'source:_SERVER',
  'source:ctx.request.body',
  'source:getFirst',
  'source:getOriginalFilename',
  'source:getQueryParams',
  'source:getValue',
  'source:next/headers.cookies',
  'source:next/headers.headers',
  'source:request.body',
  'source:request.params',
  'source:request.query',
  'source:searchParams.get',
]

const sources: Record<Language, SourceCase[]> = {
  python: [
    { name: 'request.query_params.get', expression: 'request.query_params.get("input")' },
    { name: 'request.headers.get', expression: 'request.headers.get("X-Input")' },
    { name: 'request.get_data', expression: 'request.get_data(as_text=True)' },
    { name: 'request.get_signed_cookie', expression: 'request.get_signed_cookie("input")' },
  ],
  java: [
    { name: 'getHeaders', expression: 'request.getHeaders().getFirst("X-Input")' },
    { name: 'uri', expression: 'nettyRequest.uri()' },
    { name: 'getArgument', expression: 'environment.getArgument("input")' },
  ],
  javascript: [
    { name: 'request.nextUrl.searchParams', expression: 'request.nextUrl.searchParams.get("input")' },
    { name: 'request.cookies', expression: 'request.cookies.get("input").value' },
    { name: 'request.raw.url', expression: 'request.raw.url' },
    { name: 'ctx.request.querystring', expression: 'ctx.request.querystring' },
  ],
  php: [
    { name: 'Request.header', expression: 'Request::header("X-Input")' },
    { name: 'Request.cookie', expression: 'Request::cookie("input")' },
    { name: 'request.getContent', expression: '$request->getContent()' },
    { name: 'request.getPayload', expression: '$request->getPayload()->get("input")' },
  ],
}

const sinks: Record<Language, SinkCase[]> = {
  python: [
    { name: 'jinja2.Template', call: (v) => `jinja2.Template(${v})` },
    { name: 'sqlalchemy.text', call: (v) => `sqlalchemy.text(${v})` },
    { name: 'yaml.unsafe_load', call: (v) => `yaml.unsafe_load(${v})` },
    { name: 'pickle.load', call: (v) => `pickle.load(io.BytesIO(${v}))` },
    { name: 'subprocess.check_output', call: (v) => `subprocess.check_output(${v}, shell=True)` },
    { name: 'subprocess.getoutput', call: (v) => `subprocess.getoutput("printf '%s' " + ${v})` },
    { name: 'flask.render_template_string', call: (v) => `flask.render_template_string(${v})` },
    { name: 'httpx.get', call: (v) => `httpx.get(${v})` },
    { name: 'flask.make_response', call: (v) => `flask.make_response(${v})` },
    { name: 're.compile', call: (v) => `re.compile(${v})` },
  ],
  java: [
    { name: 'url', call: (v) => `builder.url(${v});` },
    { name: 'uri', call: (v) => `client.uri(${v});` },
    { name: 'createNativeQuery', call: (v) => `session.createNativeQuery(${v});` },
    { name: 'loadAs', call: (v) => `yaml.loadAs(${v}, Object.class);` },
    { name: 'evaluate', call: (v) => `shell.evaluate(${v});` },
    { name: 'println', call: (v) => `writer.println(${v});` },
    { name: 'compile', call: (v) => `Pattern.compile(${v});` },
    { name: 'setHeader', call: (v) => `response.setHeader("X-Label", ${v});` },
  ],
  javascript: [
    { name: 'prisma.$executeRawUnsafe', call: (v) => `prisma.$executeRawUnsafe(${v});` },
    { name: 'got.get', call: (v) => `got.get(${v});` },
    { name: 'undici.request', call: (v) => `undici.request(${v});` },
    { name: 'Handlebars.SafeString', call: (v) => `new Handlebars.SafeString(${v});` },
    { name: 'knex.schema.raw', call: (v) => `knex.schema.raw(${v});` },
    { name: 'vm.compileFunction', call: (v) => `vm.compileFunction(${v});` },
    { name: 'globalThis.RegExp', call: (v) => `new globalThis.RegExp(${v}, "u");` },
  ],
  php: [
    { name: 'DB.raw', call: (v) => `DB::raw(${v});` },
    { name: 'DB.select', call: (v) => `DB::select(${v});` },
    { name: 'executeStatement', call: (v) => `$connection->executeStatement(${v});` },
    { name: 'requestAsync', call: (v) => `$client->requestAsync("GET", ${v});` },
    { name: 'createTemplate', call: (v) => `$twig->createTemplate(${v});` },
    { name: 'Blade.render', call: (v) => `Blade::render(${v});` },
    { name: 'setContent', call: (v) => `$response->setContent(${v});` },
    { name: 'whereRaw', call: (v) => `$builder->whereRaw(${v});` },
  ],
}

const sanitizers: Record<Language, SanitizerCase[]> = {
  python: [
    {
      id: 'ext2.python.shell-arg',
      expression: (v) => `shlex.quote(${v})`,
      sink: 'subprocess.getoutput',
      wrongSink: 'jinja2.Template',
    },
    {
      id: 'ext2.python.markupsafe',
      expression: (v) => `markupsafe.escape(${v})`,
      sink: 'flask.make_response',
      wrongSink: 'jinja2.Template',
    },
    {
      id: 'ext2.python.html',
      expression: (v) => `html.escape(${v})`,
      sink: 'flask.make_response',
      wrongSink: 'jinja2.Template',
    },
    { id: 'ext2.python.regex', expression: (v) => `re.escape(${v})`, sink: 're.compile', wrongSink: 'jinja2.Template' },
  ],
  java: [
    {
      id: 'ext2.java.header',
      expression: (v) => `URLEncoder.encode(${v}, "UTF-8")`,
      sink: 'setHeader',
      wrongSink: 'evaluate',
    },
    { id: 'ext2.java.html', expression: (v) => `Encode.forHtml(${v})`, sink: 'println', wrongSink: 'evaluate' },
    { id: 'ext2.java.regex', expression: (v) => `Pattern.quote(${v})`, sink: 'compile', wrongSink: 'evaluate' },
  ],
  javascript: [
    {
      id: 'ext2.js.html',
      expression: (v) => `_.escape(${v})`,
      sink: 'Handlebars.SafeString',
      wrongSink: 'vm.compileFunction',
    },
    {
      id: 'ext2.js.he',
      expression: (v) => `he.encode(${v})`,
      sink: 'Handlebars.SafeString',
      wrongSink: 'vm.compileFunction',
    },
    {
      id: 'ext2.js.regex',
      expression: (v) => `RegExp.escape(${v})`,
      sink: 'globalThis.RegExp',
      wrongSink: 'vm.compileFunction',
    },
  ],
  php: [
    { id: 'ext2.php.html', expression: (v) => `e(${v})`, sink: 'setContent', wrongSink: 'createTemplate' },
    {
      id: 'ext2.php.laminas-html',
      expression: (v) => `$escaper->escapeHtml(${v})`,
      sink: 'setContent',
      wrongSink: 'createTemplate',
    },
  ],
}

function packPath(language: Language): string {
  return path.join(root, `resource/example-rule-config/rule_config_${settings[language].file}_security_ext2.json`)
}

function readPack(language: Language): Pack[] {
  return JSON.parse(fs.readFileSync(packPath(language), 'utf8'))
}

function entries(
  pack: Omit<Pack, 'sanitizers'> & { sanitizers: Rule[] | Record<string, Rule[]> }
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

function directoryIdentities(directory: string, filenames?: string[]): string[] {
  return (
    filenames ?? fs.readdirSync(directory).filter((f) => f.endsWith('.json') && !f.endsWith('_security_ext2.json'))
  ).flatMap((filename) => {
    const data = JSON.parse(fs.readFileSync(path.join(directory, filename), 'utf8'))
    return (Array.isArray(data) ? data : [data]).flatMap((pack) =>
      entries(pack)
        .filter(({ rule }) => rule.fsig || rule.path)
        .map(({ kind, rule }) => identity(kind, rule))
    )
  })
}

const previousPacks = [
  {
    directory: path.resolve(root, '../../worktrees-wave2/pr4'),
    env: 'YASA_PR4_ROOT',
    files: ['rule_config_nextjs.json'],
  },
  {
    directory: path.resolve(root, '../../worktrees-wave12/pr29'),
    env: 'YASA_PR29_ROOT',
    files: [
      'rule_config_java_spring_security_ext.json',
      'rule_config_js_web_security_ext.json',
      'rule_config_php_framework_security_ext.json',
    ],
  },
]

function call(language: Language, name: string, value: string): string {
  const sink = sinks[language].find((s) => s.name === name)
  assert.ok(sink, `missing ${language} sink fixture ${name}`)
  return sink.call(value)
}

function inputName(language: Language): string {
  return language === 'php' ? '$input' : 'input'
}

function declaration(language: Language, expression: string): string {
  return language === 'python'
    ? `input = ${expression}`
    : language === 'java'
      ? `String input = ${expression};`
      : language === 'php'
        ? `$input = ${expression};`
        : `const input = ${expression};`
}

function fixture(language: Language, name: string, body: string): string {
  if (language === 'python')
    return `import io, jinja2, sqlalchemy, yaml, pickle, subprocess, flask, httpx, re, shlex, markupsafe, html\ndef run(request):\n${body
      .split('\n')
      .map((line) => `    ${line}`)
      .join('\n')}\n`
  if (language === 'javascript')
    return `const got = require('got');
const undici = require('undici');
const Handlebars = require('handlebars');
const knex = require('knex');
const vm = require('vm');
const _ = require('lodash');
const he = require('he');
function run(request, ctx, prisma) {
${body}
}
module.exports = { run };\n`
  if (language === 'php')
    return `<?php
use Illuminate\\Support\\Facades\\Request;
use Illuminate\\Support\\Facades\\DB;
use Illuminate\\Support\\Facades\\Blade;
class ${name}Service {
public function run_${name}($ignored) {
$request = new Symfony\\Component\\HttpFoundation\\Request();
$connection = new Doctrine\\DBAL\\Connection([], $driver);
$client = new GuzzleHttp\\Client();
$twig = new Twig\\Environment(new Twig\\Loader\\ArrayLoader([]));
$response = new Symfony\\Component\\HttpFoundation\\Response();
$builder = new Illuminate\\Database\\Query\\Builder($connection);
$escaper = new Laminas\\Escaper\\Escaper("UTF-8");
${body}
}
}\n`
  return `package ext2;
import org.springframework.http.server.reactive.ServerHttpRequest;
import io.netty.handler.codec.http.HttpRequest;
import graphql.schema.DataFetchingEnvironment;
import okhttp3.Request.Builder;
import org.springframework.web.reactive.function.client.WebClient.UriSpec;
import org.hibernate.Session;
import org.yaml.snakeyaml.Yaml;
import groovy.lang.GroovyShell;
import javax.servlet.jsp.JspWriter;
import jakarta.servlet.http.HttpServletResponse;
import java.util.regex.Pattern;
import java.net.URLEncoder;
import org.owasp.encoder.Encode;
public class ${name} {
  public static void run(ServerHttpRequest request, HttpRequest nettyRequest,
    DataFetchingEnvironment environment, Builder builder, UriSpec client,
    Session session, Yaml yaml, GroovyShell shell, JspWriter writer,
    HttpServletResponse response) throws Exception {
${body}
  }
}\n`
}

function cases(language: Language): Case[] {
  const input = inputName(language)
  const declared = declaration(language, sources[language][0].expression)
  const defaultSink = sinks[language][0].name
  const result: Case[] = [
    ...sources[language].map((s, i) => ({
      name: `Source${i}`,
      body: `${declaration(language, s.expression)}\n${call(language, defaultSink, input)}`,
      sink: defaultSink,
    })),
    ...sinks[language].flatMap((s, i) => [
      { name: `Sink${i}`, body: `${declared}\n${s.call(input)}`, sink: s.name },
      { name: `Constant${i}`, body: `${declared}\n${s.call('"fixed-example"')}`, clean: true },
    ]),
    ...sanitizers[language].flatMap((s, i) => [
      {
        name: `Sanitized${i}`,
        body: `${declared}\n${call(language, s.sink, s.expression(input))}`,
        sink: s.sink,
        sanitizer: s.id,
      },
      {
        name: `WrongContext${i}`,
        body: `${declared}\n${call(language, s.wrongSink, s.expression(input))}`,
        sink: s.wrongSink,
      },
      {
        name: `IgnoredReturn${i}`,
        body: `${declared}\n${s.expression(input)}${language === 'python' ? '' : ';'}\n${call(language, s.sink, input)}`,
        sink: s.sink,
      },
    ]),
  ]
  if (language === 'python') result.push({ name: 'SafeYaml', body: `${declared}\nyaml.safe_load(input)`, clean: true })
  return result
}

describe('Extended framework RuleConfigs batch 2', function () {
  this.timeout(480000)
  let tempRoot: string
  let Rules: any
  let Checker: any
  let SanitizerChecker: any
  let savedConfig: Record<string, unknown>
  let savedRules: unknown[]
  let savedReady: boolean
  let savedSanitizers: unknown
  let savedMatches: Map<unknown, unknown>
  let prior: Set<string>

  before(() => {
    const report = path.join(root, 'report')
    fs.mkdirSync(report, { recursive: true })
    tempRoot = fs.mkdtempSync(path.join(report, 'ext2-'))
    savedConfig = { ...Config }
    Config.logDir = path.join(tempRoot, 'loader-logs/yasa')
    Config.logLevel = 'error'
    Rules = require('../../src/checker/common/rules-basic-handler')
    Checker = require('../../src/checker/common/checker')
    SanitizerChecker = require('../../src/checker/sanitizer/sanitizer-checker')
    savedRules = [...Rules.getRules()]
    savedReady = Rules.getPreprocessReady()
    savedSanitizers = SanitizerChecker.sanitizerMap
    savedMatches = new Map(SanitizerChecker.matchSanitizerResultMap)
    prior = new Set([...directoryIdentities(path.join(root, 'resource/example-rule-config')), ...previousExtensions])
    const baseline = process.env.YASA_BASELINE_ROOT || path.resolve(root, '../../worktrees/baseline')
    if (process.env.YASA_BASELINE_ROOT) assert.ok(fs.existsSync(baseline), 'missing explicit YASA_BASELINE_ROOT')
    const baselineConfigs = path.join(baseline, 'resource/example-rule-config')
    if (fs.existsSync(baselineConfigs)) for (const id of directoryIdentities(baselineConfigs)) prior.add(id)
    for (const reference of previousPacks) {
      const directory = process.env[reference.env] || reference.directory
      if (process.env[reference.env]) assert.ok(fs.existsSync(directory), `missing explicit ${reference.env}`)
      const configDir = path.join(directory, 'resource/example-rule-config')
      if (fs.existsSync(configDir)) for (const id of directoryIdentities(configDir)) prior.add(id)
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
    if (savedConfig) {
      for (const key of Object.keys(Config)) if (!(key in savedConfig)) delete Config[key]
      Object.assign(Config, savedConfig)
    }
    if (tempRoot && !process.env.YASA_KEEP_EXT2_REPORTS) fs.rmSync(tempRoot, { recursive: true, force: true })
  })

  it('contains exactly 60 distinct (kind, fsig/path) identities, ignoring type and argument differences', () => {
    const ids = languages.flatMap((language) =>
      entries(readPack(language)[0]).map(({ kind, rule }) => identity(kind, rule))
    )
    assert.strictEqual(ids.length, 60)
    assert.strictEqual(new Set(ids).size, 60)
  })

  it('pins all previous extension identities and agrees with live PR4/PR29 files when available', () => {
    assert.ok(previousExtensions.length > 60)
    assert.strictEqual(new Set(previousExtensions).size, previousExtensions.length)
    const live: string[] = []
    let liveReferences = 0
    for (const reference of previousPacks) {
      const directory = path.join(process.env[reference.env] || reference.directory, 'resource/example-rule-config')
      if (fs.existsSync(directory)) {
        live.push(...directoryIdentities(directory, reference.files))
        liveReferences++
      }
    }
    for (const id of live) assert.ok(previousExtensions.includes(id), `unrecorded previous extension ${id}`)
    if (liveReferences === previousPacks.length)
      assert.deepStrictEqual([...new Set(live)].sort(), [...previousExtensions].sort())
  })

  for (const language of languages) {
    describe(language, () => {
      const pack = readPack(language)[0]
      const all = entries(pack)
      it('uses the exact supported pack shape and declared category counts', () => {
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
          sources[language].map((entry) => entry.name)
        )
        assert.deepStrictEqual(
          pack.sinks.FuncCallTaintSink.map((rule) => rule.fsig),
          sinks[language].map((entry) => entry.name)
        )
        assert.deepStrictEqual(
          pack.sanitizers.map((rule) => rule.id),
          sanitizers[language].map((entry) => entry.id)
        )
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
            assert.strictEqual(typeof rule.calleeType, 'string')
          }
          if ('sanitizerIds' in rule) keys.push('sanitizerIds')
          if ('argNum' in rule) {
            keys.push('argNum')
            assert.ok(Number.isInteger(rule.argNum) && rule.argNum! >= 0)
          }
          assert.deepStrictEqual(Object.keys(rule).sort(), keys.sort())
          assert.ok(typeof (rule.fsig ?? rule.path) === 'string' && (rule.fsig ?? rule.path)!.length > 0)
          if (kind === 'source') {
            assert.strictEqual(rule.scopeFile, 'all')
            assert.strictEqual(rule.scopeFunc, 'all')
          } else {
            assert.ok(Array.isArray(rule.args) && rule.args.length > 0)
            assert.ok(rule.args!.every((arg) => typeof arg === 'string' && /^(\*|-1|\d+)$/.test(arg)))
          }
          if (kind === 'sink') {
            assert.ok(rule.attribute && typeof rule.attribute === 'string')
            for (const sanitizerId of rule.sanitizerIds ?? [])
              assert.strictEqual(pack.sanitizers.filter((entry) => entry.id === sanitizerId).length, 1)
          }
          if (kind === 'sanitizer') {
            assert.ok(rule.id?.startsWith(`ext2.${language === 'javascript' ? 'js' : language}.`))
            assert.strictEqual(rule.sanitizerType, 'FunctionCallSanitizer')
            assert.strictEqual(rule.sanitizerScenario, 'SANITIZER.FILTER_BY_FUNCTIONCALL')
            assert.deepStrictEqual(rule.args, ['0'])
            assert.ok(pack.sinks.FuncCallTaintSink.some((sink) => sink.sanitizerIds?.includes(rule.id!)))
          }
        })

        it(`has no baseline, PR4, PR29 or other batch-2 duplicate for ${id}`, () => {
          assert.ok(!prior.has(id), `duplicate ${id}`)
          assert.strictEqual(
            languages
              .flatMap((lang) => entries(readPack(lang)[0]))
              .filter((entry) => identity(entry.kind, entry.rule) === id).length,
            1
          )
        })
      }

      it('loads every unchanged source, sink and sanitizer through RulesBasicHandler and CheckerBase', () => {
        Config.ruleConfigFile = packPath(language)
        Rules.initRules()
        assert.deepStrictEqual(Rules.getRules(), [pack])
        const checker = new Checker(undefined, settings[language].checker)
        assert.deepStrictEqual(checker.checkerRuleConfigContent, pack)
        Rules.setPreprocessReady(true)
        SanitizerChecker.sanitizerMap = undefined
        SanitizerChecker.matchSanitizerResultMap.clear()
        assert.deepStrictEqual(SanitizerChecker.findAllSanitizers(), pack.sanitizers)
        for (const rule of pack.sinks.FuncCallTaintSink)
          assert.deepStrictEqual(
            SanitizerChecker.findSanitizerByIds(rule.sanitizerIds),
            pack.sanitizers.filter((sanitizer) => rule.sanitizerIds?.includes(sanitizer.id!))
          )
      })

      for (const rule of pack.sinks.FuncCallTaintSink) {
        it(`selects the actual dangerous argument of ${rule.fsig}`, () => {
          const values = [{ sid: 'zero' }, { sid: 'one' }, { sid: 'two' }]
          const callInfo = { callArgs: { args: values.map((value, index) => ({ value, index, kind: 'positional' })) } }
          assert.deepStrictEqual(
            Rules.prepareArgs(callInfo, undefined, rule),
            rule.args!.map((arg) => values[Number(arg)])
          )
          assert.deepStrictEqual(Rules.prepareArgs({ callArgs: { args: [] } }, undefined, rule), [])
        })
      }

      describe('real analyzer CLI and SARIF', () => {
        const matrix = cases(language)
        let findings: Finding[]
        let noSourceFindings: Finding[]
        let cliRuns = 0

        before(() => {
          const directory = path.join(tempRoot, language)
          const project = path.join(directory, 'project')
          fs.mkdirSync(project, { recursive: true })
          const configured = readPack(language)
          configured[0].entrypoints = matrix.map((testCase) => {
            const filename = `${testCase.name}.${settings[language].ext}`
            fs.writeFileSync(path.join(project, filename), fixture(language, testCase.name, testCase.body))
            return {
              ...(language === 'java'
                ? { filePath: '' }
                : {
                    filePath:
                      language === 'php' ? `${path.sep}${filename}` : language === 'python' ? `/${filename}` : filename,
                  }),
              functionName: language === 'php' ? `run_${testCase.name}` : 'run',
              ...(language === 'java' ? { packageName: `ext2.${testCase.name}` } : {}),
            }
          })
          // PHP's Service collector resolves method closures that are absent
          // from its custom-entrypoint registry. The unused parameter is the
          // collector's arity requirement; source-removal still must be clean.
          if (language === 'php') delete configured[0].entrypoints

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
                analyzer: settings[language].analyzer,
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
              language === 'php' ? 'BOTH' : 'ONLY_CUSTOM',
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
                'Python CLI requires the real uast4py parser; set YASA_UAST_SDK_PATH (no mocked parser or skipped gate)'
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
            // This engine omits an empty SARIF artifact. Accept that only for
            // the source-removal control after a completed, nonempty scan.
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

        it('runs two successful isolated CLI processes and the source-removal control stays clean', () => {
          assert.strictEqual(cliRuns, 2)
          assert.deepStrictEqual(noSourceFindings, [])
        })

        for (const testCase of matrix) {
          it(`${testCase.name}: ${testCase.clean ? 'constant/safe API produces no SARIF finding' : testCase.sanitizer ? 'retains the correct context-specific sanitizer annotation' : 'reports the expected unsanitized taint flow'}`, () => {
            const filename = `${testCase.name}.${settings[language].ext}`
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
            const unmitigated = matching.filter(
              (entry) => !entry.matchedSanitizerTags || JSON.parse(entry.matchedSanitizerTags).length === 0
            )
            assert.strictEqual(unmitigated.length, testCase.sanitizer ? 0 : 1)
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

        it('accounts for every SARIF result and has no unexpected findings', () => {
          assert.strictEqual(findings.length, matrix.filter((testCase) => !testCase.clean).length)
          const expectedFiles = new Set(
            matrix.filter((testCase) => !testCase.clean).map((testCase) => `${testCase.name}.${settings[language].ext}`)
          )
          for (const finding of findings)
            assert.ok(expectedFiles.has(path.basename(finding.locations[0].physicalLocation.artifactLocation.uri)))
        })
      })
    })
  }
})
