import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { after, before, describe, it } from 'mocha'

type Language = 'java' | 'javascript' | 'php'
type Source = { path?: string; fsig?: string; calleeType?: string; scopeFile: string; scopeFunc: string }
type Sink = {
  fsig: string
  calleeType?: string
  args: string[]
  attribute: string
  sanitizerIds?: string[]
  argNum?: number
}
type Sanitizer = {
  id: string
  fsig: string
  calleeType?: string
  args: string[]
  sanitizerType: string
  sanitizerScenario: string
}
type Pack = {
  checkerIds: string[]
  sources: { TaintSource?: Source[]; FuncCallReturnValueTaintSource?: Source[] }
  sinks: { FuncCallTaintSink: Sink[] }
  sanitizers: Sanitizer[]
  entrypoints?: { filePath: string; functionName: string; packageName?: string }[]
}
type Finding = {
  type: string
  sinkInfo: { sinkRule: string; sinkAttribute: string[] }
  matchedSanitizerTags: { id: string }[]
  trace: { tag: string; line?: number | number[] }[]
}
type SourceCase = { name: string; expression: string }
type SinkCase = { name: string; call: (value: string) => string }
type SanitizerCase = { id: string; guard: (value: string) => string; sink: string; wrongSink: string }

const root = path.resolve(__dirname, '../..')
const Config = require('../../src/config')
const settings = {
  java: { file: 'java_spring', checker: 'taint_flow_java_input', analyzer: 'JavaAnalyzer', ext: 'java', minimum: 14 },
  javascript: {
    file: 'js_web',
    checker: 'taint_flow_js_input',
    analyzer: 'JavaScriptAnalyzer',
    ext: 'js',
    minimum: 14,
  },
  php: { file: 'php_framework', checker: 'taint_flow_php_input', analyzer: 'PhpAnalyzer', ext: 'php', minimum: 10 },
} as const

const sources: Record<Language, SourceCase[]> = {
  java: [
    { name: 'getQueryParams', expression: 'request.getQueryParams().getFirst("input")' },
    { name: 'getFirst', expression: 'headers.getFirst("input")' },
    { name: 'getValue', expression: 'cookie.getValue()' },
    { name: 'getOriginalFilename', expression: 'upload.getOriginalFilename()' },
  ],
  javascript: [
    { name: 'request.query', expression: 'request.query.input' },
    { name: 'request.params', expression: 'request.params.input' },
    { name: 'request.body', expression: 'request.body.input' },
    { name: 'ctx.request.body', expression: 'ctx.request.body.input' },
    { name: 'searchParams.get', expression: 'searchParams.get("input")' },
  ],
  php: [
    { name: '_COOKIE', expression: '$_COOKIE["input"]' },
    { name: '_FILES', expression: '$_FILES["upload"]["name"]' },
    { name: '_SERVER', expression: '$_SERVER["HTTP_X_EXAMPLE"]' },
    { name: 'Request.input', expression: 'Request::input("input")' },
    { name: 'Request.query', expression: 'Request::query("input")' },
  ],
}

const sinks: Record<Language, SinkCase[]> = {
  java: [
    { name: 'exec', call: (v) => `runtime.exec(${v});` },
    { name: 'command', call: (v) => `process.command(${v});` },
    { name: 'eval', call: (v) => `engine.eval(${v});` },
    { name: 'forName', call: (v) => `Class.forName(${v});` },
    { name: 'openConnection', call: (v) => `new URL(${v}).openConnection();` },
    { name: 'getForObject', call: (v) => `rest.getForObject(${v}, String.class);` },
    { name: 'readAllBytes', call: (v) => `Files.readAllBytes(Paths.get(${v}));` },
    { name: 'write', call: (v) => `Files.write(Paths.get(${v}), new byte[0]);` },
    { name: 'sendRedirect', call: (v) => `response.sendRedirect(${v});` },
    { name: 'print', call: (v) => `writer.print(${v});` },
    { name: 'executeQuery', call: (v) => `statement.executeQuery("SELECT name FROM examples WHERE id=" + ${v});` },
  ],
  javascript: [
    { name: 'vm.runInNewContext', call: (v) => `vm.runInNewContext(${v});` },
    { name: 'vm.runInThisContext', call: (v) => `vm.runInThisContext(${v});` },
    { name: 'Function', call: (v) => `new Function(${v});` },
    { name: 'eval', call: (v) => `eval(${v});` },
    { name: 'res.redirect', call: (v) => `res.redirect('/items/' + ${v});` },
    { name: 'res.send', call: (v) => `res.send(${v});` },
    { name: 'document.write', call: (v) => `document.write(${v});` },
    { name: 'sequelize.query', call: (v) => `sequelize.query(${v});` },
    { name: 'knex.raw', call: (v) => `knex.raw(${v});` },
    { name: 'fs.readFileSync', call: (v) => `fs.readFileSync('/srv/uploads/' + ${v} + '.txt');` },
  ],
  php: [
    { name: 'eval', call: (v) => `eval(${v});` },
    { name: 'preg_replace', call: (v) => `preg_replace(${v}, "sample", "sample");` },
    { name: 'unserialize', call: (v) => `unserialize(${v});` },
    { name: 'header', call: (v) => `header("X-Example: " . ${v});` },
    {
      name: 'move_uploaded_file',
      call: (v) => `move_uploaded_file("/tmp/example-upload", "/srv/uploads/" . ${v} . ".txt");`,
    },
    { name: 'file_put_contents', call: (v) => `file_put_contents("/srv/uploads/" . ${v} . ".txt", "sample");` },
    { name: 'unlink', call: (v) => `unlink("/srv/uploads/" . ${v} . ".txt");` },
    { name: 'simplexml_load_string', call: (v) => `simplexml_load_string(${v});` },
    { name: 'printf', call: (v) => `printf(${v});` },
    { name: 'system', call: (v) => `system("echo " . ${v});` },
    { name: 'mysqli_query', call: (v) => `mysqli_query($db, "SELECT name FROM examples WHERE id=" . ${v});` },
  ],
}

const sanitizers: Record<Language, SanitizerCase[]> = {
  java: [
    { id: 'ext.java.html', guard: (v) => `HtmlUtils.htmlEscape(${v})`, sink: 'print', wrongSink: 'eval' },
    { id: 'ext.java.esapi-html', guard: (v) => `encoder.encodeForHTML(${v})`, sink: 'print', wrongSink: 'eval' },
    { id: 'ext.java.integer', guard: (v) => `Integer.parseInt(${v})`, sink: 'executeQuery', wrongSink: 'forName' },
  ],
  javascript: [
    { id: 'ext.js.dompurify', guard: (v) => `DOMPurify.sanitize(${v})`, sink: 'res.send', wrongSink: 'eval' },
    { id: 'ext.js.html', guard: (v) => `validator.escape(${v})`, sink: 'res.send', wrongSink: 'eval' },
    {
      id: 'ext.js.uri-component',
      guard: (v) => `encodeURIComponent(${v})`,
      sink: 'res.redirect',
      wrongSink: 'sequelize.query',
    },
    { id: 'ext.js.basename', guard: (v) => `path.basename(${v})`, sink: 'fs.readFileSync', wrongSink: 'eval' },
  ],
  php: [
    {
      id: 'ext.php.html',
      guard: (v) => `htmlspecialchars(${v}, ENT_QUOTES | ENT_SUBSTITUTE, "UTF-8")`,
      sink: 'printf',
      wrongSink: 'eval',
    },
    { id: 'ext.php.integer', guard: (v) => `intval(${v})`, sink: 'mysqli_query', wrongSink: 'unserialize' },
    { id: 'ext.php.shell-arg', guard: (v) => `escapeshellarg(${v})`, sink: 'system', wrongSink: 'printf' },
    { id: 'ext.php.basename', guard: (v) => `basename(${v})`, sink: 'file_put_contents', wrongSink: 'eval' },
  ],
}

const defaultSource: Record<Language, string> = {
  java: 'cookie.getValue()',
  javascript: 'request.query.input',
  php: '$_COOKIE["input"]',
}
const defaultSink: Record<Language, string> = { java: 'exec', javascript: 'eval', php: 'eval' }

function packPath(language: Language): string {
  return path.join(root, `resource/example-rule-config/rule_config_${settings[language].file}_security_ext.json`)
}

function loadPack(language: Language): Pack[] {
  return JSON.parse(fs.readFileSync(packPath(language), 'utf8'))
}

function sourceName(source: Source): string {
  return source.path ?? source.fsig ?? ''
}

function call(language: Language, name: string, expression: string): string {
  const sink = sinks[language].find((entry) => entry.name === name)
  assert.ok(sink, `missing fixture for ${language} sink ${name}`)
  return sink.call(expression)
}

function input(language: Language, expression = defaultSource[language]): string {
  return language === 'java'
    ? `String input = ${expression};`
    : language === 'php'
      ? `$input = ${expression};`
      : `const input = ${expression};`
}

function inputName(language: Language): string {
  return language === 'php' ? '$input' : 'input'
}

function fixture(language: Language, body: string, automaticEntrypoint = false): string {
  if (language === 'java') {
    const imports = `import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.HttpHeaders;
import jakarta.servlet.http.Cookie;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.client.RestTemplate;
import jakarta.servlet.http.HttpServletResponse;
import javax.script.ScriptEngine;
import java.io.PrintWriter;
import java.sql.Statement;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Paths;
import org.springframework.web.util.HtmlUtils;
import org.owasp.esapi.Encoder;
import java.lang.Integer;
import java.lang.Class;
import java.lang.Runtime;`
    const signature = automaticEntrypoint
      ? 'public static void main(String[] args) throws Exception'
      : `public static void run(ServerHttpRequest request, HttpHeaders headers, Cookie cookie,
      MultipartFile upload, ScriptEngine engine, RestTemplate rest,
      HttpServletResponse response, PrintWriter writer, Statement statement,
      Encoder encoder, ProcessBuilder process, Runtime runtime) throws Exception`
    return `package extended;
${imports}
public class Example {
  ${signature} {
    ${automaticEntrypoint ? 'Cookie cookie = new Cookie("input", "sample");\nRuntime runtime = Runtime.getRuntime();' : ''}
    ${body}
  }
}
`
  }
  if (language === 'javascript') {
    return `const vm = require('vm');
const fs = require('fs');
const path = require('path');
const validator = require('validator');
const DOMPurify = require('dompurify');
const sequelize = require('sequelize');
const knex = require('knex');
function route(request, ctx, res, document) {
  const searchParams = new URLSearchParams('input=sample');
  ${body}
}
`
  }
  return `<?php
use Illuminate\\Support\\Facades\\Request;
class ExampleService {
 public function run($ignored) {
  ${body}
}
}
`
}

// The engine retains raw, sanitizer-annotated findings. This is an explicit
// consumer view, not an assertion that YASA deletes those raw findings.
function unmitigated(findings: Finding[]): Finding[] {
  return findings.filter((finding) => finding.matchedSanitizerTags.length === 0)
}

describe('Extended framework RuleConfig packs (real project analyzers)', function () {
  this.timeout(60000)
  let tempRoot: string
  let sequence = 0
  let originalConfig: Record<string, unknown>
  let Rules: any
  let SanitizerChecker: any
  let previousRules: unknown[]
  let previousReady: boolean
  let previousSanitizers: unknown
  let previousMatches: Map<unknown, unknown>
  let analyzers: Record<Language, any>

  before(() => {
    originalConfig = { ...Config }
    fs.mkdirSync(path.join(root, 'report'), { recursive: true })
    tempRoot = fs.mkdtempSync(path.join(root, 'report/extended-ruleconfigs-'))
    Config.logDir = path.join(tempRoot, 'logs/yasa')
    Config.logLevel = 'error'
    Rules = require('../../src/checker/common/rules-basic-handler')
    SanitizerChecker = require('../../src/checker/sanitizer/sanitizer-checker')
    previousRules = [...Rules.getRules()]
    previousReady = Rules.getPreprocessReady()
    previousSanitizers = SanitizerChecker.sanitizerMap
    previousMatches = new Map(SanitizerChecker.matchSanitizerResultMap)
    analyzers = {
      java: require('../../src/engine/analyzer/java/common/java-analyzer'),
      javascript: require('../../src/engine/analyzer/javascript/common/js-analyzer'),
      php: require('../../src/engine/analyzer/php/common/php-analyzer'),
    }
  })

  after(() => {
    if (originalConfig) {
      for (const key of Object.keys(Config)) {
        if (!(key in originalConfig)) delete Config[key]
      }
      Object.assign(Config, originalConfig)
    }
    if (Rules) {
      const currentRules = Rules.getRules()
      currentRules.splice(0, currentRules.length, ...previousRules)
      Rules.setPreprocessReady(previousReady)
    }
    if (SanitizerChecker) {
      SanitizerChecker.sanitizerMap = previousSanitizers
      SanitizerChecker.matchSanitizerResultMap.clear()
      for (const [key, value] of previousMatches) SanitizerChecker.matchSanitizerResultMap.set(key, value)
    }
    if (tempRoot) fs.rmSync(tempRoot, { recursive: true, force: true })
  })

  async function analyze(
    language: Language,
    code: string,
    variant?: Pack[],
    automaticEntrypoint = false
  ): Promise<Finding[]> {
    // Unique directories prevent parser/source-line cache hits across controls.
    const directory = path.join(tempRoot, String(++sequence))
    fs.mkdirSync(directory, { recursive: true })
    const filename = `Example.${settings[language].ext}`
    fs.writeFileSync(path.join(directory, filename), code)
    let configFile = packPath(language)
    if (!automaticEntrypoint && (language === 'java' || variant)) {
      const pack = variant ?? loadPack(language)
      if (language === 'java')
        pack[0].entrypoints = [
          {
            filePath: path.join(directory, filename),
            functionName: 'run',
            packageName: 'extended.Example',
          },
        ]
      configFile = path.join(directory, 'rules.json')
      fs.writeFileSync(configFile, JSON.stringify(pack))
    }
    const checkerIds = [settings[language].checker, 'sanitizer']
    Object.assign(Config, {
      language,
      analyzer: settings[language].analyzer,
      maindir: directory,
      maindirPrefix: directory,
      ruleConfigFile: configFile,
      checkerIds,
      checkerPackIds: [],
      printers: [],
      entryPointMode: language === 'java' && !automaticEntrypoint ? 'ONLY_CUSTOM' : 'BOTH',
      reportDir: directory,
      workerCount: 1,
      loadDefaultRule: true,
      loadExternalRule: true,
      loadContextEnvironment: false,
      saveContextEnvironment: false,
      miniSaveContextEnvironment: false,
      dumpEntrypoint: false,
      dataflowDb: false,
      incrementalRuntime: undefined,
    })
    Rules.setPreprocessReady(false)
    SanitizerChecker.sanitizerMap = undefined
    SanitizerChecker.matchSanitizerResultMap.clear()
    const analyzer = new analyzers[language]({ ...Config, examineIssues: true, mode: { intra: true }, sanity: true })
    // analyzeProject initializes Java's scan deadline and follows the CLI path.
    const result = await analyzer.analyzeProject(directory)
    assert.ok(result && typeof result === 'object', `${language} analysis failed`)
    assert.ok(analyzer.entryPoints.length > 0, `${language} did not execute an entrypoint`)
    const checker = analyzer.getCheckerManager().registered_checkers[settings[language].checker]
    assert.ok(checker, `${language} checker was not loaded`)
    assert.strictEqual(
      checker.checkerRuleConfigContent.sinks.FuncCallTaintSink.length,
      (variant ?? loadPack(language))[0].sinks.FuncCallTaintSink.length
    )
    const findings: Finding[] = result.taintflow ?? []
    for (const finding of findings) {
      assert.strictEqual(finding.type, settings[language].checker)
      assert.ok(
        Array.isArray(finding.trace) && finding.trace.some((step) => step.tag === 'SOURCE: '),
        'missing real source trace'
      )
      assert.ok(
        finding.trace.some((step) => step.tag === 'SINK: '),
        'missing real sink trace'
      )
      assert.ok(Array.isArray(finding.matchedSanitizerTags), 'missing sanitizer metadata')
    }
    return findings
  }

  function matches(findings: Finding[], sink: string): Finding[] {
    return findings.filter((finding) => finding.sinkInfo.sinkRule === sink)
  }

  for (const language of Object.keys(settings) as Language[]) {
    describe(language, () => {
      it('uses the supported schema, unique rules and resolvable sanitizer IDs', () => {
        const pack = loadPack(language)
        assert.strictEqual(pack.length, 1)
        const rule = pack[0]
        assert.deepStrictEqual(Object.keys(rule).sort(), ['checkerIds', 'sanitizers', 'sinks', 'sources'])
        assert.ok(rule.checkerIds.includes(settings[language].checker))
        assert.ok(
          rule.checkerIds.every((id) =>
            [
              'taint_flow_java_input',
              'taint_flow_java_input_inner',
              'taint_flow_js_input',
              'taint_flow_php_input',
            ].includes(id)
          )
        )
        const allSources = Object.values(rule.sources).flat()
        assert.deepStrictEqual(
          allSources.map(sourceName),
          sources[language].map((entry) => entry.name)
        )
        assert.deepStrictEqual(
          rule.sinks.FuncCallTaintSink.map((entry) => entry.fsig),
          sinks[language].map((entry) => entry.name)
        )
        assert.deepStrictEqual(
          rule.sanitizers.map((entry) => entry.id),
          sanitizers[language].map((entry) => entry.id)
        )
        const identities = [
          ...allSources.map((s) => `source:${s.path ?? s.fsig}:${s.calleeType ?? ''}`),
          ...rule.sinks.FuncCallTaintSink.map((s) => `sink:${s.fsig}:${s.calleeType ?? ''}:${s.args}`),
          ...rule.sanitizers.map((s) => `sanitizer:${s.fsig}:${s.calleeType ?? ''}`),
        ]
        assert.strictEqual(new Set(identities).size, identities.length)
        assert.ok(identities.length >= settings[language].minimum)
        const ids = new Set(rule.sanitizers.map((s) => s.id))
        assert.strictEqual(ids.size, rule.sanitizers.length)
        for (const source of allSources) {
          assert.ok(sourceName(source))
          assert.strictEqual(source.scopeFile, 'all')
          assert.strictEqual(source.scopeFunc, 'all')
        }
        for (const sink of rule.sinks.FuncCallTaintSink) {
          assert.ok(sink.attribute && sink.fsig)
          assert.ok(sink.args.length > 0 && sink.args.every((arg) => /^(\*|-1|\d+)$/.test(arg)))
          for (const id of sink.sanitizerIds ?? []) assert.ok(ids.has(id), `dangling sanitizer ${id}`)
        }
        for (const sanitizer of rule.sanitizers) {
          assert.strictEqual(sanitizer.sanitizerType, 'FunctionCallSanitizer')
          assert.strictEqual(sanitizer.sanitizerScenario, 'SANITIZER.FILTER_BY_FUNCTIONCALL')
          assert.deepStrictEqual(sanitizer.args, ['0'])
          assert.ok(rule.sinks.FuncCallTaintSink.some((sink) => sink.sanitizerIds?.includes(sanitizer.id)))
        }
      })

      it('loads the unchanged production pack through the real analyzer and automatic entrypoint collector', async () => {
        const name = inputName(language)
        const code = fixture(language, `${input(language)}\n${call(language, defaultSink[language], name)}`, true)
        const findings = await analyze(language, code, undefined, true)
        assert.ok(unmitigated(matches(findings, defaultSink[language])).length > 0)
      })

      for (const source of sources[language]) {
        it(`source ${source.name} creates an unsafe flow`, async () => {
          const code = fixture(
            language,
            `${input(language, source.expression)}\n${call(language, defaultSink[language], inputName(language))}`
          )
          const pack = loadPack(language)
          for (const key of ['TaintSource', 'FuncCallReturnValueTaintSource'] as const) {
            if (pack[0].sources[key])
              pack[0].sources[key] = pack[0].sources[key]!.filter((entry) => sourceName(entry) === source.name)
          }
          const findings = await analyze(language, code, pack)
          assert.ok(unmitigated(matches(findings, defaultSink[language])).length > 0)
        })

        it(
          language === 'php'
            ? `source ${source.name} does not taint a literal control`
            : `source ${source.name} stops introducing taint without configured sources`,
          async () => {
            const pack = loadPack(language)
            pack[0].sources = {}
            const code = fixture(
              language,
              `${input(language, language === 'php' ? '"sample"' : source.expression)}\n${call(language, defaultSink[language], inputName(language))}`
            )
            assert.strictEqual((await analyze(language, code, pack)).length, 0)
          }
        )
      }

      for (const sink of sinks[language]) {
        it(`sink ${sink.name} reports the configured tainted position`, async () => {
          const findings = await analyze(
            language,
            fixture(language, `${input(language)}\n${sink.call(inputName(language))}`)
          )
          assert.ok(unmitigated(matches(findings, sink.name)).length > 0)
        })

        it(`sink ${sink.name} accepts a literal without an unsafe flow`, async () => {
          const findings = await analyze(language, fixture(language, sink.call('"sample"')))
          assert.strictEqual(findings.length, 0)
        })

        it(`sink ${sink.name} stops reporting when only that sink rule is removed`, async () => {
          const pack = loadPack(language)
          pack[0].sinks.FuncCallTaintSink = pack[0].sinks.FuncCallTaintSink.filter((entry) => entry.fsig !== sink.name)
          const findings = await analyze(
            language,
            fixture(language, `${input(language)}\n${sink.call(inputName(language))}`),
            pack
          )
          assert.strictEqual(findings.length, 0)
        })
      }

      for (const sanitizer of sanitizers[language]) {
        it(`sanitizer ${sanitizer.id} annotates its guarded flow and leaves no unmitigated finding`, async () => {
          const name = inputName(language)
          const code = fixture(language, `${input(language)}\n${call(language, sanitizer.sink, sanitizer.guard(name))}`)
          const findings = matches(await analyze(language, code), sanitizer.sink)
          assert.ok(findings.length > 0, 'raw finding must remain visible on this engine baseline')
          assert.ok(
            findings.every((finding) => finding.matchedSanitizerTags.some((tag) => tag.id === sanitizer.id)),
            'expected the exact configured sanitizer ID'
          )
          assert.strictEqual(unmitigated(findings).length, 0)
        })

        it(`sanitizer ${sanitizer.id} is required for that annotation`, async () => {
          const pack = loadPack(language)
          pack[0].sanitizers = pack[0].sanitizers.filter((entry) => entry.id !== sanitizer.id)
          for (const sink of pack[0].sinks.FuncCallTaintSink)
            sink.sanitizerIds = sink.sanitizerIds?.filter((id) => id !== sanitizer.id)
          const name = inputName(language)
          const code = fixture(language, `${input(language)}\n${call(language, sanitizer.sink, sanitizer.guard(name))}`)
          assert.ok(unmitigated(matches(await analyze(language, code, pack), sanitizer.sink)).length > 0)
        })

        it(`sanitizer ${sanitizer.id} does not guard the original value if its return is unused`, async () => {
          const name = inputName(language)
          const code = fixture(
            language,
            `${input(language)}\n${sanitizer.guard(name)};\n${call(language, sanitizer.sink, name)}`
          )
          assert.ok(unmitigated(matches(await analyze(language, code), sanitizer.sink)).length > 0)
        })

        it(`sanitizer ${sanitizer.id} cannot annotate an unlinked sink`, async () => {
          const name = inputName(language)
          const guarded = language === 'java' ? `String.valueOf(${sanitizer.guard(name)})` : sanitizer.guard(name)
          const code = fixture(language, `${input(language)}\n${call(language, sanitizer.wrongSink, guarded)}`)
          assert.ok(unmitigated(matches(await analyze(language, code), sanitizer.wrongSink)).length > 0)
        })

        const linkedSinks = loadPack(language)[0].sinks.FuncCallTaintSink.filter(
          (sink) => sink.sanitizerIds?.includes(sanitizer.id) && sink.fsig !== sanitizer.sink
        )
        for (const linked of linkedSinks) {
          it(`sanitizer ${sanitizer.id} also guards linked sink ${linked.fsig}`, async () => {
            const code = fixture(
              language,
              `${input(language)}\n${call(language, linked.fsig, sanitizer.guard(inputName(language)))}`
            )
            const findings = matches(await analyze(language, code), linked.fsig)
            assert.ok(findings.length > 0)
            assert.ok(findings.every((finding) => finding.matchedSanitizerTags.some((tag) => tag.id === sanitizer.id)))
            assert.strictEqual(unmitigated(findings).length, 0)
          })
        }
      }
    })
  }

  const positionControls: { language: Language; name: string; body: string; sink?: string }[] = [
    {
      language: 'java',
      name: 'Files.write does not treat file contents as a path',
      body: 'Files.write(Paths.get("/srv/uploads/sample.txt"), input.getBytes());',
    },
    {
      language: 'java',
      name: 'RestTemplate checks the URL rather than URI-variable arguments',
      body: 'rest.getForObject("https://example.invalid/items/{id}", String.class, input);',
    },
    {
      language: 'javascript',
      name: 'readFileSync does not treat encoding as a path',
      body: 'fs.readFileSync("/srv/uploads/sample.txt", input);',
    },
    {
      language: 'javascript',
      name: 'document.write checks its second argument',
      body: 'document.write("sample", input);',
      sink: 'document.write',
    },
    {
      language: 'javascript',
      name: 'Function checks its final body argument',
      body: 'new Function("value", input);',
      sink: 'Function',
    },
    {
      language: 'javascript',
      name: 'Function also matches ordinary call syntax',
      body: 'Function(input);',
      sink: 'Function',
    },
    {
      language: 'php',
      name: 'move_uploaded_file checks destination rather than temporary input path',
      body: 'move_uploaded_file($input, "/srv/uploads/sample.txt");',
    },
    {
      language: 'php',
      name: 'file_put_contents does not treat file contents as a path',
      body: 'file_put_contents("/srv/uploads/sample.txt", $input);',
    },
    {
      language: 'php',
      name: 'preg_replace checks the regex rather than replacement or subject',
      body: 'preg_replace("/sample/", $input, $input);',
    },
  ]
  for (const control of positionControls) {
    it(control.name, async () => {
      const code = fixture(control.language, `${input(control.language)}\n${control.body}`)
      const findings = await analyze(control.language, code)
      if (control.sink) assert.ok(unmitigated(matches(findings, control.sink)).length > 0)
      else assert.strictEqual(findings.length, 0)
    })
  }

  it('verifies at least 36 distinct source, sink and sanitizer rules across the three packs', () => {
    const total = (Object.keys(settings) as Language[]).reduce((count, language) => {
      const rule = loadPack(language)[0]
      return (
        count + Object.values(rule.sources).flat().length + rule.sinks.FuncCallTaintSink.length + rule.sanitizers.length
      )
    }, 0)
    assert.ok(total >= 36)
  })
})
