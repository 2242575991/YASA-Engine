import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { createHash } from 'crypto'
import { spawnSync } from 'child_process'
import { after, before, describe, it } from 'mocha'

type Language = 'go' | 'python' | 'java' | 'php'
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
  sinks: Record<string, Rule[]>
  sanitizers: Rule[] | Record<string, Rule[]>
  entrypoints?: { filePath: string; functionName: string; packageName?: string }[]
}
type SinkCase = { name: string; call: (v: string) => string }
type SanitizerCase = { id: string; expression: (v: string) => string; sink: string; wrongSink: string }
type Case = { name: string; body: string; sink?: string; sanitizer?: string; clean?: boolean }
type PhysicalLocation = { artifactLocation: { uri: string }; region: { startLine: number; snippet?: { text: string } } }
type Finding = {
  sinkInfo: { sinkRule: string; sinkAttribute: string[] }
  matchedSanitizerTags?: string
  locations: { physicalLocation: PhysicalLocation }[]
  codeFlows: { threadFlows: { locations: { location: { physicalLocation: PhysicalLocation } }[] }[] }[]
}

const root = path.resolve(__dirname, '../..')
const artifacts = path.join(root, 'logs/pr51-validation-artifacts')
const settings = {
  go: { file: 'go_microservices', analyzer: 'GoAnalyzer', extension: 'go' },
  python: { file: 'python_microservices', analyzer: 'PythonAnalyzer', extension: 'py' },
  java: { file: 'java_microservices', analyzer: 'JavaAnalyzer', extension: 'java' },
  php: { file: 'php_enterprise', analyzer: 'PhpAnalyzer', extension: 'php' },
} as const
const languages = Object.keys(settings) as Language[]

// Historical identities absent from the checked-in baseline. This portable
// snapshot is supplemented by EVERY JSON in each available reference checkout
// and EVERY example JSON at PR4's commit; it is never an allowlist of our rules.
const historicalIdentities: string[] = [
  'callee:*fiber.Ctx:GetReqHeaders',
  'callee:*fiber.Ctx:Queries',
  'callee:*http.Request:PathValue',
  'callee:*net.Dialer:DialContext',
  'callee:*template.Template:Parse',
  'callee:Class:forName',
  'callee:Doctrine\\DBAL\\Connection:executeStatement',
  'callee:GuzzleHttp\\Client:requestAsync',
  'callee:Illuminate\\Database\\Query\\Builder:whereRaw',
  'callee:Integer:parseInt',
  'callee:Laminas\\Escaper\\Escaper:escapeHtml',
  'callee:ProcessBuilder:command',
  'callee:Symfony\\Component\\HttpFoundation\\Response:setContent',
  'callee:Twig\\Environment:createTemplate',
  'callee:echo.Context:HTMLBlob',
  'callee:echo.Context:QueryParam',
  'callee:graphql.schema.DataFetchingEnvironment:getArgument',
  'callee:groovy.lang.GroovyShell:evaluate',
  'callee:html:EscapeString',
  'callee:io.netty.handler.codec.http.HttpRequest:uri',
  'callee:jakarta.servlet.http.Cookie:getValue',
  'callee:jakarta.servlet.http.HttpServletResponse:sendRedirect',
  'callee:jakarta.servlet.http.HttpServletResponse:setHeader',
  'callee:java.io.PrintWriter:print',
  'callee:java.lang.ClassLoader:loadClass',
  'callee:java.lang.reflect.Method:invoke',
  'callee:java.net.URLEncoder:encode',
  'callee:java.nio.file.Files:delete',
  'callee:java.nio.file.Files:readAllBytes',
  'callee:java.nio.file.Files:readString',
  'callee:java.nio.file.Files:write',
  'callee:java.util.regex.Pattern:compile',
  'callee:javax.naming.InitialContext:lookup',
  'callee:javax.naming.directory.DirContext:search',
  'callee:javax.servlet.http.HttpServletRequest:getCookies',
  'callee:javax.servlet.http.HttpServletRequest:getPathInfo',
  'callee:javax.servlet.jsp.JspWriter:append',
  'callee:javax.servlet.jsp.JspWriter:println',
  'callee:javax.xml.ws.WebServiceContext:getMessageContext',
  'callee:net/http:NewRequestWithContext',
  'callee:okhttp3.Request.Builder:url',
  'callee:org.apache.commons.text.StringEscapeUtils:escapeHtml4',
  'callee:org.apache.velocity.app.VelocityEngine:mergeTemplate',
  'callee:org.hibernate.Session:createNativeQuery',
  'callee:org.owasp.encoder.Encode:forHtml',
  'callee:org.owasp.encoder.Encode:forHtmlContent',
  'callee:org.owasp.esapi.Encoder:encodeForHTML',
  'callee:org.springframework.http.HttpHeaders:getFirst',
  'callee:org.springframework.http.server.reactive.ServerHttpRequest:getHeaders',
  'callee:org.springframework.http.server.reactive.ServerHttpRequest:getQueryParams',
  'callee:org.springframework.ldap.support.LdapEncoder:filterEncode',
  'callee:org.springframework.web.client.RestTemplate:getForEntity',
  'callee:org.springframework.web.client.RestTemplate:getForObject',
  'callee:org.springframework.web.multipart.MultipartFile:getOriginalFilename',
  'callee:org.springframework.web.reactive.function.client.WebClient.UriSpec:uri',
  'callee:org.springframework.web.util.HtmlUtils:htmlEscape',
  'callee:org.yaml.snakeyaml.Yaml:loadAs',
  'callee:os:MkdirAll',
  'callee:os:Open',
  'callee:os:Symlink',
  'callee:os:WriteFile',
  'callee:regexp:Compile',
  'callee:regexp:QuoteMeta',
  'callee:text/template:HTMLEscapeString',
  'sanitizer:DOMPurify.sanitize',
  'sanitizer:EscapeString',
  'sanitizer:HTMLEscapeString',
  'sanitizer:Number',
  'sanitizer:Pattern.quote',
  'sanitizer:QuoteMeta',
  'sanitizer:RegExp.escape',
  'sanitizer:_.escape',
  'sanitizer:bleach.clean',
  'sanitizer:django.utils.html.escape',
  'sanitizer:e',
  'sanitizer:encode',
  'sanitizer:encodeForHTML',
  'sanitizer:encodeURIComponent',
  'sanitizer:entities.escapeText',
  'sanitizer:escapeHtml',
  'sanitizer:escapeHtml4',
  'sanitizer:filterEncode',
  'sanitizer:forHtml',
  'sanitizer:forHtmlContent',
  'sanitizer:he.encode',
  'sanitizer:html.escape',
  'sanitizer:htmlEscape',
  'sanitizer:markupsafe.escape',
  'sanitizer:parseInt',
  'sanitizer:path.basename',
  'sanitizer:re.escape',
  'sanitizer:sanitizeHtml',
  'sanitizer:shlex.quote',
  'sanitizer:validator.escape',
  'sanitizer:xml.sax.saxutils.escape',
  'sanitizer:xss',
  'sink:Blade.render',
  'sink:Compile',
  'sink:DB.raw',
  'sink:DB.select',
  'sink:DialContext',
  'sink:Function',
  'sink:HTMLBlob',
  'sink:Handlebars.SafeString',
  'sink:MkdirAll',
  'sink:NewRequestWithContext',
  'sink:NextResponse.redirect',
  'sink:Open',
  'sink:Parse',
  'sink:Symlink',
  'sink:WriteFile',
  'sink:aiohttp.ClientSession.get',
  'sink:append',
  'sink:axios.request',
  'sink:child_process.execFileSync',
  'sink:command',
  'sink:compile',
  'sink:createNativeQuery',
  'sink:createTemplate',
  'sink:delete',
  'sink:django.utils.safestring.mark_safe',
  'sink:document.write',
  'sink:evaluate',
  'sink:executeStatement',
  'sink:flask.make_response',
  'sink:flask.render_template_string',
  'sink:forName',
  'sink:fs.promises.readFile',
  'sink:fs.promises.unlink',
  'sink:fs.promises.writeFile',
  'sink:fs/promises.readFile',
  'sink:getForEntity',
  'sink:getForObject',
  'sink:globalThis.RegExp',
  'sink:got.get',
  'sink:http.get',
  'sink:httpx.get',
  'sink:importlib.import_module',
  'sink:invoke',
  'sink:jinja2.Template',
  'sink:knex.raw',
  'sink:knex.schema.raw',
  'sink:loadAs',
  'sink:loadClass',
  'sink:lodash.template',
  'sink:lookup',
  'sink:lxml.etree.fromstring',
  'sink:mako.template.Template',
  'sink:mergeTemplate',
  'sink:mssql.Request.batch',
  'sink:next/navigation.redirect',
  'sink:next/server.NextResponse.redirect',
  'sink:pickle.load',
  'sink:println',
  'sink:prisma.$executeRawUnsafe',
  'sink:pug.render',
  'sink:re.compile',
  'sink:readAllBytes',
  'sink:readString',
  'sink:reply.send',
  'sink:requestAsync',
  'sink:res.redirect',
  'sink:search',
  'sink:sendRedirect',
  'sink:setContent',
  'sink:setHeader',
  'sink:shutil.rmtree',
  'sink:sqlalchemy.text',
  'sink:subprocess.check_output',
  'sink:subprocess.getoutput',
  'sink:tarfile.TarFile.extractall',
  'sink:undici.request',
  'sink:uri',
  'sink:url',
  'sink:vm.compileFunction',
  'sink:whereRaw',
  'sink:write',
  'sink:xml.dom.minidom.parseString',
  'sink:yaml.unsafe_load',
  'sink:zipfile.ZipFile.extractall',
  'source:GetReqHeaders',
  'source:PathValue',
  'source:Queries',
  'source:QueryParam',
  'source:Request.cookie',
  'source:Request.header',
  'source:Request.input',
  'source:Request.query',
  'source:args.input',
  'source:ctx.request.querystring',
  'source:event.data',
  'source:getArgument',
  'source:getCookies',
  'source:getFirst',
  'source:getHeaders',
  'source:getMessageContext',
  'source:getOriginalFilename',
  'source:getPathInfo',
  'source:getQueryParams',
  'source:getValue',
  'source:next/headers.cookies',
  'source:next/headers.headers',
  'source:request.COOKIES.get',
  'source:request.META.get',
  'source:request.cookies',
  'source:request.getContent',
  'source:request.getPayload',
  'source:request.get_data',
  'source:request.get_signed_cookie',
  'source:request.headers.get',
  'source:request.match_info.get',
  'source:request.nextUrl.searchParams',
  'source:request.payload',
  'source:request.query_params.get',
  'source:request.raw.url',
  'source:searchParams.get',
  'source:uri',
]

function packPath(language: Language): string {
  return path.join(root, `resource/example-rule-config/rule_config_${settings[language].file}_ext4.json`)
}

function readPacks(file: string): Pack[] {
  const data = JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, ''))
  return Array.isArray(data) ? data : [data]
}

function entries(pack: Pack): { kind: Kind; rule: Rule }[] {
  const flatten = (group: Rule[] | Record<string, Rule[]> | undefined) =>
    Array.isArray(group) ? group : Object.values(group || {}).flat()
  return (['source', 'sink', 'sanitizer'] as Kind[]).flatMap((kind) =>
    flatten(kind === 'source' ? pack.sources : kind === 'sink' ? pack.sinks : pack.sanitizers).map((rule) => ({
      kind,
      rule,
    }))
  )
}

// Deliberately independent projections: type names, languages, checker IDs,
// argument positions and attributes cannot disguise an existing kind/fsig.
function identities(kind: Kind, rule: Rule): string[] {
  return [
    ...(rule.fsig ? [`${kind}:${rule.fsig}`] : []),
    ...(rule.calleeType && rule.fsig ? [`callee:${rule.calleeType}:${rule.fsig}`] : []),
    ...(kind === 'source' && rule.path ? [`source:${rule.path}`] : []),
  ]
}

function referenceInventory(): {
  prior: Set<string>
  audit: object[]
  available: Set<string>
  liveHistorical: string[]
} {
  const additions = new Set(languages.map((language) => path.basename(packPath(language))))
  const prior = new Set(historicalIdentities)
  const audit: object[] = []
  const available = new Set<string>()
  const live = new Set<string>()
  const baseline = new Set<string>()
  const inspect = (label: string, files: { name: string; text: string }[]) => {
    const keys = new Set<string>()
    for (const file of files) {
      const parsed = JSON.parse(file.text.replace(/^\uFEFF/, ''))
      for (const pack of Array.isArray(parsed) ? parsed : [parsed])
        for (const { kind, rule } of entries(pack)) for (const key of identities(kind, rule)) keys.add(key)
    }
    for (const key of keys) prior.add(key)
    if (label !== 'checkout') for (const key of keys) live.add(key)
    if (label === 'baseline') for (const key of keys) baseline.add(key)
    available.add(label)
    audit.push({
      reference: label,
      files: files.length,
      identities: keys.size,
      kindIdentities: [...keys].filter((key) => !key.startsWith('callee:')).length,
      inventorySHA256: createHash('sha256')
        .update([...keys].sort().join('\n'))
        .digest('hex'),
    })
  }
  const inspectDirectory = (label: string, directory: string, explicit = false) => {
    if (explicit) assert.ok(fs.existsSync(directory), `missing explicit ${label}: ${directory}`)
    if (!fs.existsSync(directory)) return
    const files = fs
      .readdirSync(directory)
      .filter((name) => name.endsWith('.json') && !additions.has(name))
      .sort()
    assert.ok(files.length, `empty ${label} reference directory`)
    inspect(
      label,
      files.map((name) => ({ name, text: fs.readFileSync(path.join(directory, name), 'utf8') }))
    )
  }
  inspectDirectory('checkout', path.join(root, 'resource/example-rule-config'))
  const references = [
    ['baseline', 'YASA_BASELINE_ROOT', 'worktrees/baseline'],
    ['PR29', 'YASA_PR29_ROOT', 'worktrees-wave12/pr29'],
    ['PR36', 'YASA_PR36_ROOT', 'worktrees-wave14/pr36'],
    ['PR43', 'YASA_PR43_ROOT', 'worktrees-wave16/pr43'],
  ]
  for (const [label, env, directory] of references)
    inspectDirectory(
      label,
      path.join(process.env[env] || path.resolve(root, '../..', directory), 'resource/example-rule-config'),
      !!process.env[env]
    )
  if (process.env.YASA_PR4_ROOT) {
    inspectDirectory('PR4', path.join(process.env.YASA_PR4_ROOT, 'resource/example-rule-config'), true)
  } else {
    const tree = spawnSync('git', ['ls-tree', '-r', '--name-only', '1ca2046', 'resource/example-rule-config'], {
      cwd: root,
      encoding: 'utf8',
    })
    if (tree.status === 0) {
      const files = tree.stdout
        .trim()
        .split(/\r?\n/)
        .filter((name) => name.endsWith('.json'))
        .map((name) => {
          const result = spawnSync('git', ['show', `1ca2046:${name}`], {
            cwd: root,
            encoding: 'utf8',
            maxBuffer: 4 * 1024 * 1024,
          })
          assert.strictEqual(result.status, 0, result.stderr)
          return { name, text: result.stdout }
        })
      assert.ok(files.length, 'empty PR4 commit inventory')
      inspect('PR4', files)
    }
  }
  return { prior, audit, available, liveHistorical: [...live].filter((key) => !baseline.has(key)).sort() }
}

const sources: Record<Language, { name: string; expression: string }[]> = {
  go: [
    { name: 'chi.URLParam', expression: 'chi.URLParam(request, "input")' },
    { name: 'ctx.PostBody', expression: 'string(ctx.PostBody())' },
    { name: 'ctx.UserValue', expression: 'fmt.Sprint(ctx.UserValue("input"))' },
  ],
  python: [
    { name: 'request.get_cookie', expression: 'request.get_cookie("input")' },
    { name: 'request.args.get', expression: 'request.args.get("input")' },
    { name: 'request.form.get', expression: 'request.form.get("input")' },
  ],
  java: [
    { name: 'getParam', expression: 'request.getParam("input")' },
    { name: 'getBodyAsString', expression: 'context.getBodyAsString()' },
    { name: 'pathParam', expression: 'context.pathParam("input")' },
  ],
  php: [
    { name: 'request.getParsedBody', expression: '$request->getParsedBody()["input"]' },
    { name: 'request.getQueryParam', expression: '$request->getQueryParam("input")' },
    { name: 'request.getServerParam', expression: '$request->getServerParam("HTTP_X_INPUT")' },
  ],
}

const sinks: Record<Language, SinkCase[]> = {
  go: [
    { name: 'Chdir', call: (v) => `os.Chdir(${v})` },
    { name: 'Truncate', call: (v) => `os.Truncate(${v}, 0)` },
    { name: 'Chmod', call: (v) => `os.Chmod(${v}, 0600)` },
    { name: 'Link', call: (v) => `os.Link("fixed-source", ${v})` },
    { name: 'Dial', call: (v) => `net.Dial("tcp", ${v})` },
    { name: 'LookPath', call: (v) => `exec.LookPath(${v})` },
    { name: 'MustCompile', call: (v) => `regexp.MustCompile(${v})` },
    { name: 'ParseExpr', call: (v) => `parser.ParseExpr(${v})` },
    { name: 'Fprint', call: (v) => `fmt.Fprint(writer, ${v})` },
  ],
  python: [
    { name: 'marshal.loads', call: (v) => `marshal.loads(${v})` },
    { name: 'shelve.open', call: (v) => `shelve.open(${v})` },
    { name: 'urllib.request.urlretrieve', call: (v) => `urllib.request.urlretrieve(${v}, "fixed-download")` },
    { name: 'tempfile.mktemp', call: (v) => `tempfile.mktemp(".txt", "fixed-", ${v})` },
    { name: 'httpx.post', call: (v) => `httpx.post(${v})` },
    { name: 'httpx.put', call: (v) => `httpx.put(${v})` },
    { name: 'jinja2.Environment.from_string', call: (v) => `jinja2.Environment().from_string(${v})` },
    { name: 'lxml.etree.XML', call: (v) => `lxml.etree.XML(${v})` },
    { name: 'sanic.response.html', call: (v) => `sanic.response.html(${v})` },
  ],
  java: [
    { name: 'addBatch', call: (v) => `statement.addBatch(${v});` },
    { name: 'executeUpdate', call: (v) => `statement.executeUpdate(${v});` },
    { name: 'parseExpression', call: (v) => `expressions.parseExpression(${v});` },
    { name: 'deleteIfExists', call: (v) => `Files.deleteIfExists(Path.of(${v}));` },
    { name: 'readAttributes', call: (v) => `Files.readAttributes(Path.of(${v}), "size");` },
    { name: 'queryForList', call: (v) => `jdbc.queryForList(${v});` },
    { name: 'newInstance', call: (v) => `URLClassLoader.newInstance(new URL[] { new URL(${v}) });` },
    { name: 'Socket', call: (v) => `new Socket(${v}, 443);` },
    { name: 'format', call: (v) => `writer.format("<div title='%s'>", ${v});` },
  ],
  php: [
    { name: 'pg_send_query', call: (v) => `pg_send_query($connection, ${v});` },
    { name: 'pg_send_query_params', call: (v) => `pg_send_query_params($connection, ${v}, []);` },
    { name: 'pg_prepare', call: (v) => `pg_prepare($connection, "fixed-statement", ${v});` },
    { name: 'ldap_modify', call: (v) => `ldap_modify($connection, ${v}, ["description" => "fixed"]);` },
    { name: 'gzopen', call: (v) => `gzopen(${v}, "rb");` },
    { name: 'parse_ini_file', call: (v) => `parse_ini_file(${v});` },
    { name: 'highlight_file', call: (v) => `highlight_file(${v});` },
    { name: 'readgzfile', call: (v) => `readgzfile(${v});` },
    { name: 'print_r', call: (v) => `print_r(${v});` },
  ],
}

const sanitizers: Record<Language, SanitizerCase[]> = {
  go: [
    { id: 'ext4.go.quoted-literal', expression: (v) => `strconv.Quote(${v})`, sink: 'ParseExpr', wrongSink: 'Chdir' },
    {
      id: 'ext4.go.ascii-literal',
      expression: (v) => `strconv.QuoteToASCII(${v})`,
      sink: 'ParseExpr',
      wrongSink: 'Chdir',
    },
    { id: 'ext4.go.html-text', expression: (v) => `template.HTMLEscaper(${v})`, sink: 'Fprint', wrongSink: 'Chdir' },
  ],
  python: [
    {
      id: 'ext4.python.xhtml',
      expression: (v) => `tornado.escape.xhtml_escape(${v})`,
      sink: 'sanic.response.html',
      wrongSink: 'shelve.open',
    },
    {
      id: 'ext4.python.conditional-html',
      expression: (v) => `django.utils.html.conditional_escape(${v})`,
      sink: 'sanic.response.html',
      wrongSink: 'shelve.open',
    },
    {
      id: 'ext4.python.nh3',
      expression: (v) => `nh3.clean(${v})`,
      sink: 'sanic.response.html',
      wrongSink: 'shelve.open',
    },
  ],
  java: [
    {
      id: 'ext4.java.html-attribute',
      expression: (v) => `Encode.forHtmlAttribute(${v})`,
      sink: 'format',
      wrongSink: 'addBatch',
    },
    {
      id: 'ext4.java.unquoted-attribute',
      expression: (v) => `Encode.forHtmlUnquotedAttribute(${v})`,
      sink: 'format',
      wrongSink: 'addBatch',
    },
    {
      id: 'ext4.java.esapi-attribute',
      expression: (v) => `encoder.encodeForHTMLAttribute(${v})`,
      sink: 'format',
      wrongSink: 'addBatch',
    },
  ],
  php: [
    { id: 'ext4.php.html', expression: (v) => `esc_html(${v})`, sink: 'print_r', wrongSink: 'gzopen' },
    { id: 'ext4.php.attribute', expression: (v) => `esc_attr(${v})`, sink: 'print_r', wrongSink: 'gzopen' },
    { id: 'ext4.php.textarea', expression: (v) => `esc_textarea(${v})`, sink: 'print_r', wrongSink: 'gzopen' },
  ],
}

function call(language: Language, name: string, value: string): string {
  const sink = sinks[language].find((candidate) => candidate.name === name)
  assert.ok(sink, `missing fixture for ${language}:${name}`)
  return sink.call(value)
}

function cases(language: Language): Case[] {
  const value = language === 'php' ? '$input' : 'input'
  const declare = (expression: string) =>
    language === 'java'
      ? `String input = ${expression};`
      : language === 'go'
        ? `input := ${expression}`
        : `${value} = ${expression}${language === 'php' ? ';' : ''}`
  const declared = declare(sources[language][0].expression)
  const matrix: Case[] = [
    ...sources[language].map((source, index) => ({
      name: `Source${index}`,
      body: `${declare(source.expression)}\n${sinks[language][0].call(value)}`,
      sink: sinks[language][0].name,
    })),
    ...sinks[language].flatMap((sink, index) => [
      { name: `Sink${index}`, body: `${declared}\n${sink.call(value)}`, sink: sink.name },
      { name: `Constant${index}`, body: `${declared}\n${sink.call('"fixed-example"')}`, clean: true },
    ]),
    ...sanitizers[language].flatMap((sanitizer, index) => [
      {
        name: `Sanitized${index}`,
        body: `${declared}\n${call(language, sanitizer.sink, sanitizer.expression(value))}`,
        sink: sanitizer.sink,
        sanitizer: sanitizer.id,
      },
      {
        name: `WrongContext${index}`,
        body: `${declared}\n${call(language, sanitizer.wrongSink, sanitizer.expression(value))}`,
        sink: sanitizer.wrongSink,
      },
      {
        name: `IgnoredReturn${index}`,
        body: `${declared}\n${sanitizer.expression(value)}${language === 'java' || language === 'php' ? ';' : ''}\n${call(language, sanitizer.sink, value)}`,
        sink: sanitizer.sink,
      },
    ]),
    {
      name: 'Reassigned',
      body: `${declared}\n${value} = "fixed-example"${language === 'java' || language === 'php' ? ';' : ''}\n${sinks[language][0].call(value)}`,
      clean: true,
    },
  ]
  if (language === 'go') {
    matrix.push({ name: 'Unselected', body: `${declared}\nfmt.Fprint(writer, "fixed-example", input)`, clean: true })
    matrix.push({ name: 'LinkFirst', body: `${declared}\nos.Link(input, "fixed-target")`, sink: 'Link' })
  }
  if (language === 'python') {
    matrix.push({
      name: 'Unselected',
      body: `${declared}\nhttpx.post("https://example.invalid", data=input)`,
      clean: true,
    })
    matrix.push({
      name: 'RetrieveDestination',
      body: `${declared}\nurllib.request.urlretrieve("https://example.invalid/fixed", input)`,
      sink: 'urllib.request.urlretrieve',
    })
    matrix.push({
      name: 'CustomPolicy',
      body: `${declared}\nsanic.response.html(nh3.clean(input, tags={"b"}))`,
      sink: 'sanic.response.html',
    })
  }
  if (language === 'java')
    matrix.push({ name: 'Unselected', body: `${declared}\nwriter.format("%s", "fixed-example", input);`, clean: true })
  if (language === 'php')
    matrix.push({
      name: 'Unselected',
      body: `${declared}\npg_send_query_params($connection, "SELECT $1", [$input]);`,
      clean: true,
    })
  return matrix
}

function fixture(language: Language, name: string, body: string): string {
  if (language === 'go')
    return `package main
import ("net/http"; chi "github.com/go-chi/chi/v5"; "github.com/valyala/fasthttp"; "os"; "net"; "os/exec"; "regexp"; "go/parser"; "fmt"; "io"; "strconv"; "html/template")
func ${name}(request *http.Request, ctx *fasthttp.RequestCtx, writer io.Writer) {
${body}
}
`
  if (language === 'python')
    return `import marshal, shelve, urllib.request, tempfile, httpx, jinja2, lxml.etree, sanic.response, tornado.escape, django.utils.html, nh3
def run(request):
${body
  .split('\n')
  .map((line) => `    ${line}`)
  .join('\n')}
`
  if (language === 'php')
    // This base's ONLY_CUSTOM collector walks an empty package table for PHP.
    // Service discovery is production code; its unused parameter must not be
    // the source of any finding. A fresh local request and source-removal scan
    // isolate these three explicit getter rules from automatic parameter taint.
    return `<?php
class ${name}Service {
public function run($unused) {
$request = new \\Slim\\Http\\Request("GET", new \\Slim\\Http\\Uri("https", "example.invalid", 443, "/"), new \\Slim\\Http\\Headers(), [], [], new \\Slim\\Http\\Body(fopen("php://memory", "r+")));
$connection = null;
${body}
}
}
`
  return `package ext4;
import io.vertx.core.http.HttpServerRequest;
import io.vertx.ext.web.RoutingContext;
import java.sql.Statement;
import java.nio.file.Files;
import java.nio.file.Path;
import java.net.URL;
import java.net.URLClassLoader;
import java.net.Socket;
import java.io.PrintWriter;
import org.springframework.expression.ExpressionParser;
import org.springframework.jdbc.core.JdbcTemplate;
import org.owasp.encoder.Encode;
import org.owasp.esapi.Encoder;
public class ${name} {
  public static void run(HttpServerRequest request, RoutingContext context, Statement statement,
    ExpressionParser expressions, JdbcTemplate jdbc, PrintWriter writer, Encoder encoder) throws Exception {
${body}
  }
}
`
}

function tags(finding: Finding): string[] {
  return (finding.matchedSanitizerTags ? JSON.parse(finding.matchedSanitizerTags) : [])
    .map((tag: { id: string }) => tag.id)
    .sort()
}

// Real CLI only: fixtures are inert source text, never executed. Missing
// parsers and dropped entrypoints are hard failures, never skips or mock data.
function runCLI(
  language: Language,
  project: string,
  output: string,
  rules: Pack[],
  expectedEntries: number
): Finding[] {
  fs.mkdirSync(output, { recursive: true })
  const configFile = path.join(output, 'rules.json')
  const cliFile = path.join(output, 'cli.json')
  fs.writeFileSync(configFile, JSON.stringify(rules))
  fs.writeFileSync(
    cliFile,
    JSON.stringify({
      language,
      analyzer: settings[language].analyzer,
      checkerIds: [`taint_flow_${language}_input`, 'sanitizer'],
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
    cliFile,
    '--ruleConfigFile',
    configFile,
    '--entrypointMode',
    language === 'go' || language === 'php' ? 'SELF_COLLECT' : 'ONLY_CUSTOM',
    '--report',
    output,
    '--intermediate-dir',
    path.join(output, 'intermediate'),
    project,
  ]
  if (language === 'go' || language === 'python') {
    const binary = process.env[language === 'go' ? 'YASA_UAST4GO' : 'YASA_UAST4PY']
    const sdk = binary || process.env.YASA_UAST_SDK_PATH || path.join(root, 'deps')
    assert.ok(
      fs.existsSync(sdk),
      `missing real ${language} parser: set YASA_UAST_SDK_PATH or YASA_UAST4${language === 'go' ? 'GO' : 'PY'}`
    )
    args.push('--uastSDKPath', sdk)
  }
  const result = spawnSync(process.execPath, args, {
    cwd: output,
    encoding: 'utf8',
    timeout: 240000,
    maxBuffer: 16 * 1024 * 1024,
    env: { ...process.env, NODE_OPTIONS: '--max-old-space-size=4096' },
  })
  const transcript = `${result.stdout || ''}\n${result.stderr || ''}`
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
    .split(/\r?\n/)
    .map((line) => JSON.parse(line))
    .filter((entry) => entry.log_key === 'scan_summary')
  assert.strictEqual(summaries.length, 1, 'missing completed scan summary')
  const summary = JSON.parse(summaries[0].string3)
  assert.strictEqual(summary.entryPointCount, expectedEntries, 'CLI dropped configured fixture entrypoints')
  const sarifPath = path.join(output, 'report.sarif')
  if (!fs.existsSync(sarifPath)) {
    assert.strictEqual(summary.findingCount, 0)
    return []
  }
  const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'))
  assert.strictEqual(sarif.version, '2.1.0')
  assert.strictEqual(sarif.runs.length, 1)
  assert.ok(Array.isArray(sarif.runs[0].results))
  assert.strictEqual(summary.findingCount, sarif.runs[0].results.length)
  return sarif.runs[0].results
}

describe('Extended framework RuleConfigs batch 4', function () {
  this.timeout(780000)
  let Config: any
  let Rules: any
  let Checker: any
  let SanitizerChecker: any
  let savedConfig: Record<string, unknown>
  let savedRules: unknown[]
  let savedReady: boolean
  let savedSanitizers: unknown
  let savedMatches: Map<unknown, unknown>
  let inventory: ReturnType<typeof referenceInventory>

  before(() => {
    fs.mkdirSync(artifacts, { recursive: true })
    Config = require('../../src/config')
    savedConfig = { ...Config }
    Config.logDir = path.join(artifacts, 'loader-logs/yasa')
    Config.logLevel = 'error'
    Rules = require('../../src/checker/common/rules-basic-handler')
    Checker = require('../../src/checker/common/checker')
    SanitizerChecker = require('../../src/checker/sanitizer/sanitizer-checker')
    savedRules = [...Rules.getRules()]
    savedReady = Rules.getPreprocessReady()
    savedSanitizers = SanitizerChecker.sanitizerMap
    savedMatches = new Map(SanitizerChecker.matchSanitizerResultMap)
    inventory = referenceInventory()
    fs.writeFileSync(path.join(artifacts, `dedup-${process.platform}.json`), JSON.stringify(inventory.audit, null, 2))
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
  })

  it('contains exactly 60 globally unique rules, 15 in each single-language pack', () => {
    const seen = new Set<string>()
    let count = 0
    for (const language of languages) {
      const all = entries(readPacks(packPath(language))[0])
      assert.strictEqual(all.length, 15)
      for (const { kind, rule } of all) {
        count++
        for (const id of identities(kind, rule)) {
          assert.ok(!seen.has(id), `batch self-duplicate: ${id}`)
          seen.add(id)
        }
      }
    }
    assert.strictEqual(count, 60)
  })

  it('audits every available reference and retains portable historical coverage', () => {
    assert.strictEqual(new Set(historicalIdentities).size, historicalIdentities.length)
    assert.strictEqual(historicalIdentities.length, 217)
    if (['baseline', 'PR4', 'PR29', 'PR36', 'PR43'].every((label) => inventory.available.has(label)))
      assert.deepStrictEqual(inventory.liveHistorical, [...historicalIdentities].sort())
    if (process.env.YASA_REQUIRE_ALL_REFERENCES === '1')
      for (const label of ['baseline', 'PR4', 'PR29', 'PR36', 'PR43'])
        assert.ok(inventory.available.has(label), `missing ${label}`)
  })

  for (const language of languages)
    describe(language, () => {
      const packs = readPacks(packPath(language))
      const pack = packs[0]
      const all = entries(pack)
      before(() => {
        Config.ruleConfigFile = packPath(language)
        Rules.initRules()
        Rules.setPreprocessReady(true)
        SanitizerChecker.sanitizerMap = undefined
        SanitizerChecker.matchSanitizerResultMap.clear()
      })

      it('uses the exact analyzer contract and 3 sources / 9 sinks / 3 sanitizers', () => {
        assert.strictEqual(packs.length, 1)
        assert.deepStrictEqual(Object.keys(pack).sort(), ['checkerIds', 'sanitizers', 'sinks', 'sources'])
        assert.deepStrictEqual(pack.checkerIds, [`taint_flow_${language}_input`])
        assert.deepStrictEqual(Object.keys(pack.sources), ['FuncCallReturnValueTaintSource'])
        assert.deepStrictEqual(Object.keys(pack.sinks), ['FuncCallTaintSink'])
        assert.ok(Array.isArray(pack.sanitizers))
        assert.deepStrictEqual(
          (['source', 'sink', 'sanitizer'] as Kind[]).map((kind) => all.filter((entry) => entry.kind === kind).length),
          [3, 9, 3]
        )
        assert.deepStrictEqual(
          pack.sources.FuncCallReturnValueTaintSource.map((rule) => rule.fsig),
          sources[language].map((source) => source.name)
        )
        assert.deepStrictEqual(
          pack.sinks.FuncCallTaintSink.map((rule) => rule.fsig),
          sinks[language].map((sink) => sink.name)
        )
        assert.deepStrictEqual(
          (pack.sanitizers as Rule[]).map((rule) => rule.id),
          sanitizers[language].map((sanitizer) => sanitizer.id)
        )
      })

      for (const { kind, rule } of all) {
        const id = identities(kind, rule)[0]
        it(`validates the supported schema of ${id}`, () => {
          const keys =
            kind === 'source'
              ? ['fsig', 'scopeFile', 'scopeFunc']
              : kind === 'sink'
                ? ['fsig', 'args', 'attribute']
                : ['id', 'sanitizerType', 'sanitizerScenario', 'fsig', 'args', 'argNum']
          if (rule.calleeType) keys.push('calleeType')
          if (rule.sanitizerIds) keys.push('sanitizerIds')
          assert.deepStrictEqual(Object.keys(rule).sort(), keys.sort())
          assert.ok(rule.fsig && typeof rule.fsig === 'string')
          if (kind === 'source') {
            assert.strictEqual(rule.scopeFile, 'all')
            assert.strictEqual(rule.scopeFunc, 'all')
          } else {
            assert.ok(rule.args?.length && rule.args.every((arg) => /^\d+$/.test(arg)))
            assert.strictEqual(new Set(rule.args).size, rule.args!.length)
          }
          if (kind === 'sink') {
            assert.ok(
              rule.attribute?.startsWith(
                language === 'python' ? 'Python' : language === 'java' ? 'Java' : language === 'php' ? 'Php' : 'Go'
              )
            )
            for (const sanitizerId of rule.sanitizerIds || [])
              assert.strictEqual((pack.sanitizers as Rule[]).filter((s) => s.id === sanitizerId).length, 1)
          }
          if (kind === 'sanitizer') {
            assert.ok(rule.id?.startsWith(`ext4.${language}.`))
            assert.strictEqual(rule.sanitizerType, 'FunctionCallSanitizer')
            assert.strictEqual(rule.sanitizerScenario, 'SANITIZER.FILTER_BY_FUNCTIONCALL')
            assert.strictEqual(rule.argNum, 1)
            assert.deepStrictEqual(rule.args, ['0'])
            assert.ok(pack.sinks.FuncCallTaintSink.some((sink) => sink.sanitizerIds?.includes(rule.id!)))
          }
        })
        it(`has no baseline/PR4/PR29/PR36/PR43 collision for ${id}`, () => {
          for (const key of identities(kind, rule)) assert.ok(!inventory.prior.has(key), `historical duplicate: ${key}`)
        })
        it(`loads ${id} unchanged through the production loader`, () => {
          const checker = new Checker(undefined, `taint_flow_${language}_input`)
          assert.deepStrictEqual(Rules.getRules(), [pack])
          assert.deepStrictEqual(checker.checkerRuleConfigContent, pack)
          assert.deepStrictEqual(SanitizerChecker.findAllSanitizers(), pack.sanitizers)
        })
      }

      describe('real analyzer CLI and SARIF 2.1.0', () => {
        const matrix = cases(language)
        let production: Finding[]
        let withoutSources: Finding[]
        let withoutSanitizers: Finding[]
        before(() => {
          const directory = fs.mkdtempSync(path.join(artifacts, `${language}-`))
          const project = path.join(directory, 'project')
          fs.mkdirSync(project)
          if (language === 'go') fs.writeFileSync(path.join(project, 'go.mod'), 'module example.test/ext4\n\ngo 1.20\n')
          const configured = readPacks(packPath(language))
          const entrypoints = matrix.map((testCase) => {
            const filename = `${testCase.name}.${settings[language].extension}`
            fs.writeFileSync(path.join(project, filename), fixture(language, testCase.name, testCase.body))
            return {
              filePath: language === 'java' ? '' : `/${filename}`,
              functionName: language === 'go' ? testCase.name : 'run',
              ...(language === 'java' ? { packageName: `ext4.${testCase.name}` } : {}),
            }
          })
          if (language === 'go') {
            // Go's default checker returns before custom collection in
            // ONLY_CUSTOM mode. Exercise all cases through its real main
            // collector and assert every case's result. This base registers
            // main twice (main collection and callgraph boundary collection).
            fs.writeFileSync(
              path.join(project, 'main.go'),
              `package main\nimport ("net/http"; "github.com/valyala/fasthttp")\nfunc main() {\n${matrix.map((testCase) => `${testCase.name}(&http.Request{}, &fasthttp.RequestCtx{}, nil)`).join('\n')}\n}\n`
            )
          }
          if (language === 'java' || language === 'python') configured[0].entrypoints = entrypoints
          const expectedEntries = language === 'go' ? 2 : matrix.length
          production = runCLI(language, project, path.join(directory, 'production'), configured, expectedEntries)
          const noSources = JSON.parse(JSON.stringify(configured)) as Pack[]
          noSources[0].sources = {}
          withoutSources = runCLI(
            language,
            project,
            path.join(directory, 'without-sources'),
            noSources,
            expectedEntries
          )
          const noSanitizers = JSON.parse(JSON.stringify(configured)) as Pack[]
          noSanitizers[0].sanitizers = []
          withoutSanitizers = runCLI(
            language,
            project,
            path.join(directory, 'without-sanitizers'),
            noSanitizers,
            expectedEntries
          )
          fs.writeFileSync(
            path.join(artifacts, `${language}-latest.json`),
            JSON.stringify(
              {
                directory,
                cases: matrix.length,
                production: production.length,
                withoutSources: withoutSources.length,
                withoutSanitizers: withoutSanitizers.length,
              },
              null,
              2
            )
          )
        })
        it('completes all three scans, preserves the full expected finding count and removes all flows without sources', () => {
          assert.deepStrictEqual(withoutSources, [])
          assert.strictEqual(
            production.length,
            matrix.filter((testCase) => !testCase.clean).length * (language === 'go' ? 2 : 1)
          )
          assert.strictEqual(withoutSanitizers.length, production.length)
        })
        for (const testCase of matrix)
          it(`${testCase.name}: ${testCase.clean ? 'zero false positives' : testCase.sanitizer ? 'exact contextual sanitizer tag' : 'real unmitigated source-to-sink trace'}`, () => {
            const filename = `${testCase.name}.${settings[language].extension}`
            const select = (findings: Finding[]) =>
              findings.filter(
                (finding) =>
                  path.basename(
                    decodeURIComponent(finding.locations[0].physicalLocation.artifactLocation.uri).replace(/\\/g, '/')
                  ) === filename
              )
            const matches = select(production)
            const untagged = select(withoutSanitizers)
            if (testCase.clean) {
              assert.deepStrictEqual(matches, [], filename)
              assert.deepStrictEqual(untagged, [], filename)
              return
            }
            const expectedFindings = language === 'go' ? 2 : 1
            assert.strictEqual(matches.length, expectedFindings, `${filename}: ${JSON.stringify(matches)}`)
            assert.strictEqual(untagged.length, expectedFindings, `sanitizer-removal lost ${filename}`)
            for (const finding of matches)
              assert.deepStrictEqual(tags(finding), testCase.sanitizer ? [testCase.sanitizer] : [])
            for (const finding of untagged) assert.deepStrictEqual(tags(finding), [])
            for (const finding of [...matches, ...untagged]) {
              assert.strictEqual(finding.sinkInfo.sinkRule, testCase.sink)
              assert.ok(finding.sinkInfo.sinkAttribute.length)
              assert.ok(finding.locations[0].physicalLocation.region.startLine > 0)
              const steps = finding.codeFlows
                .flatMap((flow) => flow.threadFlows)
                .flatMap((flow) => flow.locations)
                .map((step) => step.location.physicalLocation)
              assert.ok(steps.length >= 2, `${filename}: empty source-to-sink trace`)
              assert.ok(steps.every((step) => step.region.startLine > 0 && step.artifactLocation.uri))
              const snippets = steps.map((step) => step.region.snippet?.text || '')
              assert.ok(
                snippets.some((snippet) =>
                  /get_cookie|args\.get|form\.get|getParam|getBodyAsString|pathParam|getParsedBody|getQueryParam|getServerParam|URLParam|PostBody|UserValue/.test(
                    snippet
                  )
                ),
                `${filename}: source missing from trace: ${snippets.join('\n')}`
              )
              assert.ok(
                snippets.some((snippet) => snippet.includes(testCase.sink!.split('.').pop()!)),
                `${filename}: sink missing from trace`
              )
            }
          })
      })
    })
})
