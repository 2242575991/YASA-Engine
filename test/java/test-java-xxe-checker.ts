import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { execFileSync } from 'child_process'

const ROOT = path.resolve(__dirname, '../..')
const CHECKER = 'taint_flow_java_xxe'
const RULES = path.join(ROOT, 'resource/example-rule-config/rule_config_java_xxe.json')
const DOCTYPE = 'http://apache.org/xml/features/disallow-doctype-decl'
const GENERAL = 'http://xml.org/sax/features/external-general-entities'
const PARAMETER = 'http://xml.org/sax/features/external-parameter-entities'
const LOAD_DTD = 'http://apache.org/xml/features/nonvalidating/load-external-dtd'
const dbf = 'DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();'
const domParse = 'f.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));'
const streamSource = 'new StreamSource(new StringReader(xml))'
const doctype = (receiver = 'f', setting = 'true'): string => `${receiver}.setFeature("${DOCTYPE}", ${setting});`
const entities = (receiver = 'f', load = true): string =>
  `${receiver}.setFeature("${GENERAL}", false);\n${receiver}.setFeature("${PARAMETER}", false);\n${load ? `${receiver}.setFeature("${LOAD_DTD}", false);` : ''}`
const attributes = (receiver = 'f', stylesheet = false, setter = 'setAttribute'): string =>
  `${receiver}.${setter}(XMLConstants.ACCESS_EXTERNAL_DTD, "");\n${receiver}.${setter}(XMLConstants.ACCESS_EXTERNAL_${stylesheet ? 'STYLESHEET' : 'SCHEMA'}, "");`
const method = (body: string, params = 'String xml'): string =>
  `public void parseXml(${params}) throws Exception {\n${body}\n}`
interface Scenario {
  id: string
  description: string
  methods: string
  vulnerable: boolean
  extra?: string
  imports?: string
}
interface Result {
  ruleId?: string
  sinkInfo?: { sinkAttribute?: string[] }
  locations?: Array<{ physicalLocation?: { artifactLocation?: { uri?: string }; region?: { startLine?: number } } }>
  codeFlows?: Array<{
    threadFlows?: Array<{
      locations?: Array<{ location?: { physicalLocation?: { region?: { snippet?: { text?: string } } } } }>
    }>
  }>
}

const scenarios: Scenario[] = [
  {
    id: 'Dom',
    description: 'DocumentBuilder.parse with nested input wrappers',
    vulnerable: true,
    methods: method(`${dbf}\n${domParse}`),
  },
  {
    id: 'Sax',
    description: 'SAXParser.parse',
    vulnerable: true,
    methods: method(
      'SAXParserFactory.newInstance().newSAXParser().parse(new InputSource(new StringReader(xml)), new org.xml.sax.helpers.DefaultHandler());'
    ),
  },
  {
    id: 'StaxStream',
    description: 'XMLInputFactory.createXMLStreamReader',
    vulnerable: true,
    methods: method('XMLInputFactory.newInstance().createXMLStreamReader(new StringReader(xml));'),
  },
  {
    id: 'StaxEvent',
    description: 'XMLInputFactory.createXMLEventReader',
    vulnerable: true,
    methods: method('XMLInputFactory.newFactory().createXMLEventReader(new StringReader(xml));'),
  },
  {
    id: 'StaxOverload',
    description: 'StAX content in the second overload argument',
    vulnerable: true,
    methods: method('XMLInputFactory.newInstance().createXMLStreamReader("urn:local", new StringReader(xml));'),
  },
  {
    id: 'TransformerFactorySink',
    description: 'TransformerFactory.newTransformer',
    vulnerable: true,
    methods: method(`TransformerFactory.newInstance().newTransformer(${streamSource});`),
  },
  {
    id: 'TransformerSink',
    description: 'Transformer.transform',
    vulnerable: true,
    methods: method(
      `TransformerFactory.newInstance().newTransformer().transform(${streamSource}, new StreamResult(new StringWriter()));`
    ),
  },
  {
    id: 'SchemaSink',
    description: 'SchemaFactory.newSchema',
    vulnerable: true,
    methods: method(`SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI).newSchema(${streamSource});`),
  },
  {
    id: 'ValidatorSink',
    description: 'Validator.validate',
    vulnerable: true,
    methods: method(
      `SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI).newSchema().newValidator().validate(${streamSource});`
    ),
  },
  {
    id: 'Dom4j',
    description: 'dom4j SAXReader.read',
    vulnerable: true,
    methods: method('new SAXReader().read(new StringReader(xml));'),
  },
  {
    id: 'Jdom2',
    description: 'JDOM2 SAXBuilder.build',
    vulnerable: true,
    methods: method('new SAXBuilder().build(new StringReader(xml));'),
  },
  {
    id: 'Jdom1',
    description: 'JDOM SAXBuilder.build',
    vulnerable: true,
    methods: method('new org.jdom.input.SAXBuilder().build(new StringReader(xml));'),
  },
  {
    id: 'XmlReader',
    description: 'XMLReader.parse with a supplied parser',
    vulnerable: true,
    methods: method('reader.parse(new InputSource(new StringReader(xml)));', 'XMLReader reader, String xml'),
  },
  {
    id: 'XmlReaderFactory',
    description: 'XMLReaderFactory products',
    vulnerable: true,
    methods: method('XMLReaderFactory.createXMLReader().parse(new InputSource(new StringReader(xml)));'),
  },
  {
    id: 'HelperArgument',
    description: 'payload taint through a private helper',
    vulnerable: true,
    methods:
      method('consume(xml);') +
      `\nprivate void consume(String payload) throws Exception {\nDocumentBuilderFactory.newInstance().newDocumentBuilder().parse(new InputSource(new StringReader(payload)));\n}`,
  },
  {
    id: 'HelperReturn',
    description: 'payload taint through a helper return',
    vulnerable: true,
    methods:
      method(`${dbf}\nf.newDocumentBuilder().parse(new InputSource(new StringReader(payload(xml))));`) +
      '\nprivate String payload(String value) { return value; }',
  },
  {
    id: 'Servlet',
    description: 'javax Servlet request reader entrypoint',
    vulnerable: true,
    methods:
      'protected void doPost(javax.servlet.http.HttpServletRequest request) throws Exception {\nDocumentBuilderFactory.newInstance().newDocumentBuilder().parse(new InputSource(request.getReader()));\n}',
  },
  {
    id: 'JakartaServlet',
    description: 'jakarta Servlet request parameter source',
    vulnerable: true,
    methods:
      'public void doGet(jakarta.servlet.http.HttpServletRequest request) throws Exception {\nString xml = request.getParameter("xml");\nDocumentBuilderFactory.newInstance().newDocumentBuilder().parse(new InputSource(new StringReader(xml)));\n}',
  },
  {
    id: 'PublicInputStream',
    description: 'public utility InputStream entrypoint',
    vulnerable: true,
    methods: method('DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(input);', 'InputStream input'),
  },
  {
    id: 'FullyQualified',
    description: 'fully qualified XML factory calls',
    vulnerable: true,
    methods: method('javax.xml.parsers.DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(xml);'),
  },
  {
    id: 'LateParse',
    description: 'hardening after parse remains reportable',
    vulnerable: true,
    methods: method(`${dbf}\n${domParse}\n${doctype()}`),
  },
  {
    id: 'LateCreation',
    description: 'hardening after parser creation remains reportable',
    vulnerable: true,
    methods: method(
      `${dbf}\nDocumentBuilder p = f.newDocumentBuilder();\n${doctype()}\np.parse(new InputSource(new StringReader(xml)));`
    ),
  },
  {
    id: 'WrongInstance',
    description: 'hardening a separate factory remains reportable',
    vulnerable: true,
    methods: method(
      `${dbf}\nDocumentBuilderFactory other = DocumentBuilderFactory.newInstance();\n${doctype('other')}\n${domParse}`
    ),
  },
  {
    id: 'ReassignedFactory',
    description: 'factory reassignment invalidates configuration',
    vulnerable: true,
    methods: method(`${dbf}\n${doctype()}\nf = DocumentBuilderFactory.newInstance();\n${domParse}`),
  },
  {
    id: 'DoctypeFalse',
    description: 'disallow-doctype-decl false remains reportable',
    vulnerable: true,
    methods: method(`${dbf}\n${doctype('f', 'false')}\n${domParse}`),
  },
  {
    id: 'SecureProcessingOnly',
    description: 'FEATURE_SECURE_PROCESSING alone remains reportable',
    vulnerable: true,
    methods: method(`${dbf}\nf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);\n${domParse}`),
  },
  {
    id: 'SaxSecureProcessingOnly',
    description: 'SAX secure processing alone remains reportable',
    vulnerable: true,
    methods: method(
      'SAXParserFactory f = SAXParserFactory.newInstance();\nf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);\nf.newSAXParser().parse(xml, new org.xml.sax.helpers.DefaultHandler());'
    ),
  },
  {
    id: 'ReenabledFeature',
    description: 'a later unsafe feature value cancels a guard',
    vulnerable: true,
    methods: method(`${dbf}\n${doctype()}\n${doctype('f', 'false')}\n${domParse}`),
  },
  {
    id: 'UnknownFeatureValue',
    description: 'a later unknown feature value cancels a guard',
    vulnerable: true,
    methods: method(`${dbf}\n${doctype()}\n${doctype('f', 'flag')}\n${domParse}`, 'String xml, boolean flag'),
  },
  {
    id: 'ConditionalFeature',
    description: 'an optional hardening branch does not dominate parse',
    vulnerable: true,
    methods: method(`${dbf}\nif (flag) { ${doctype()} }\n${domParse}`, 'String xml, boolean flag'),
  },
  {
    id: 'ConditionalReset',
    description: 'a reset in either branch cancels a must-proof',
    vulnerable: true,
    methods: method(
      `${dbf}\n${doctype()}\nif (flag) { ${doctype('f', 'false')} }\n${domParse}`,
      'String xml, boolean flag'
    ),
  },
  {
    id: 'MissingDtdFeature',
    description: 'entity flags without the external DTD flag remain reportable',
    vulnerable: true,
    methods: method(`${dbf}\n${entities('f', false)}\n${domParse}`),
  },
  {
    id: 'MissingSchemaAttribute',
    description: 'one external-access attribute is insufficient',
    vulnerable: true,
    methods: method(`${dbf}\nf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");\n${domParse}`),
  },
  {
    id: 'ExternalAttributeReopened',
    description: 'external-access attributes reopened to all remain reportable',
    vulnerable: true,
    methods: method(`${dbf}\n${attributes()}\nf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "all");\n${domParse}`),
  },
  {
    id: 'StaxEntitiesOnly',
    description: 'external entities false without SUPPORT_DTD false remains reportable',
    vulnerable: true,
    methods: method(
      'XMLInputFactory f = XMLInputFactory.newInstance();\nf.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);\nf.createXMLStreamReader(new StringReader(xml));'
    ),
  },
  {
    id: 'StaxReenabled',
    description: 'StAX DTD support reenabled remains reportable',
    vulnerable: true,
    methods: method(
      'XMLInputFactory f = XMLInputFactory.newInstance();\nf.setProperty(XMLInputFactory.SUPPORT_DTD, false);\nf.setProperty(XMLInputFactory.SUPPORT_DTD, true);\nf.createXMLStreamReader(new StringReader(xml));'
    ),
  },
  {
    id: 'CaughtGuardFailure',
    description: 'a caught configuration failure may reach parse',
    vulnerable: true,
    methods: method(`${dbf}\ntry { ${doctype()} } catch (Exception ignored) {}\n${domParse}`),
  },
  {
    id: 'DoctypeGuard',
    description: 'DOM disallow-doctype-decl before creation',
    vulnerable: false,
    methods: method(`${dbf}\n${doctype()}\n${domParse}`),
  },
  {
    id: 'EntityGuard',
    description: 'complete DOM entity and DTD features',
    vulnerable: false,
    methods: method(`${dbf}\n${entities()}\n${domParse}`),
  },
  {
    id: 'AttributeGuard',
    description: 'DOM external DTD and schema access attributes',
    vulnerable: false,
    methods: method(`${dbf}\n${attributes()}\n${domParse}`),
  },
  {
    id: 'AliasGuard',
    description: 'hardening through a factory alias',
    vulnerable: false,
    methods: method(`${dbf}\nDocumentBuilderFactory alias = f;\n${doctype('alias')}\n${domParse}`),
  },
  {
    id: 'SnapshotGuard',
    description: 'later factory changes do not alter an existing hardened parser',
    vulnerable: false,
    methods: method(
      `${dbf}\n${doctype()}\nDocumentBuilder p = f.newDocumentBuilder();\n${doctype('f', 'false')}\np.parse(new InputSource(new StringReader(xml)));`
    ),
  },
  {
    id: 'SaxGuard',
    description: 'hardened SAXParserFactory',
    vulnerable: false,
    methods: method(
      `SAXParserFactory f = SAXParserFactory.newInstance();\n${doctype()}\nf.newSAXParser().parse(xml, new org.xml.sax.helpers.DefaultHandler());`
    ),
  },
  {
    id: 'StaxConstantGuard',
    description: 'StAX SUPPORT_DTD constant false',
    vulnerable: false,
    methods: method(
      'XMLInputFactory f = XMLInputFactory.newInstance();\nf.setProperty(XMLInputFactory.SUPPORT_DTD, false);\nf.createXMLStreamReader(new StringReader(xml));'
    ),
  },
  {
    id: 'StaxStringGuard',
    description: 'StAX literal property names and boxed booleans',
    vulnerable: false,
    methods: method(
      'XMLInputFactory f = XMLInputFactory.newFactory();\nf.setProperty("javax.xml.stream.isSupportingExternalEntities", false);\nf.setProperty("javax.xml.stream.supportDTD", Boolean.FALSE);\nf.createXMLEventReader(new StringReader(xml));'
    ),
  },
  {
    id: 'TransformerGuard',
    description: 'transformer factory DTD and stylesheet attributes',
    vulnerable: false,
    methods: method(
      `TransformerFactory f = TransformerFactory.newInstance();\n${attributes('f', true)}\nf.newTransformer().transform(${streamSource}, new StreamResult(new StringWriter()));`
    ),
  },
  {
    id: 'TransformerCreationGuard',
    description: 'hardened stylesheet compilation',
    vulnerable: false,
    methods: method(
      `TransformerFactory f = TransformerFactory.newInstance();\n${attributes('f', true)}\nf.newTransformer(${streamSource});`
    ),
  },
  {
    id: 'SchemaGuard',
    description: 'schema factory external-access properties',
    vulnerable: false,
    methods: method(
      `SchemaFactory f = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);\n${attributes('f', false, 'setProperty')}\nf.newSchema(${streamSource});`
    ),
  },
  {
    id: 'ValidatorGuard',
    description: 'validator external-access properties',
    vulnerable: false,
    methods: method(
      `Validator f = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI).newSchema().newValidator();\n${attributes('f', false, 'setProperty')}\nf.validate(${streamSource});`
    ),
  },
  {
    id: 'Dom4jGuard',
    description: 'dom4j parser features',
    vulnerable: false,
    methods: method(`SAXReader f = new SAXReader();\n${doctype()}\nf.read(new StringReader(xml));`),
  },
  {
    id: 'Jdom2Guard',
    description: 'JDOM2 parser features',
    vulnerable: false,
    methods: method(`SAXBuilder f = new SAXBuilder();\n${doctype()}\nf.build(new StringReader(xml));`),
  },
  {
    id: 'Jdom1Guard',
    description: 'JDOM parser features',
    vulnerable: false,
    methods: method(
      `org.jdom.input.SAXBuilder f = new org.jdom.input.SAXBuilder();\n${doctype()}\nf.build(new StringReader(xml));`
    ),
  },
  {
    id: 'XmlReaderGuard',
    description: 'XMLReader parser features',
    vulnerable: false,
    methods: method(
      `${doctype('reader')}\nreader.parse(new InputSource(new StringReader(xml)));`,
      'XMLReader reader, String xml'
    ),
  },
  {
    id: 'BothBranchesGuard',
    description: 'identical configuration in both branches',
    vulnerable: false,
    methods: method(
      `${dbf}\nif (flag) { ${doctype()} } else { ${doctype()} }\n${domParse}`,
      'String xml, boolean flag'
    ),
  },
  {
    id: 'BranchLocalParse',
    description: 'hardening and parse in the same branch',
    vulnerable: false,
    methods: method(`${dbf}\nif (flag) { ${doctype()}\n${domParse} }`, 'String xml, boolean flag'),
  },
  {
    id: 'ConstantXml',
    description: 'literal XML without an untrusted input',
    vulnerable: false,
    methods: method(
      'DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(new InputSource(new StringReader("<root/>")));',
      ''
    ),
  },
  {
    id: 'ReassignedInput',
    description: 'a constant replacement is not a fresh parameter source',
    vulnerable: false,
    methods: method(`xml = "<root/>";\n${dbf}\n${domParse}`),
  },
  {
    id: 'UnrelatedParser',
    description: 'an unrelated local parse method is not an XML sink',
    vulnerable: false,
    methods: method('new LocalParser().parse(xml);'),
    extra: 'class LocalParser { public void parse(String value) {} }',
  },
  {
    id: 'MixedCreation',
    description: 'an early parser remains unsafe beside a later hardened parser',
    vulnerable: true,
    methods: method(
      `${dbf}\nDocumentBuilder early = f.newDocumentBuilder();\n${doctype()}\nDocumentBuilder late = f.newDocumentBuilder();\nearly.parse(new InputSource(new StringReader(xml)));\nlate.parse(new InputSource(new StringReader(xml)));`
    ),
  },
  {
    id: 'SaxReaderProductGuard',
    description: 'factory hardening through SAXParser.getXMLReader',
    vulnerable: false,
    methods: method(
      `SAXParserFactory f = SAXParserFactory.newInstance();\n${doctype()}\nf.newSAXParser().getXMLReader().parse(new InputSource(new StringReader(xml)));`
    ),
  },
  {
    id: 'AliasReassignment',
    description: 'reassigning an alias preserves the original hardened factory',
    vulnerable: false,
    methods: method(
      `${dbf}\n${doctype()}\nDocumentBuilderFactory alias = f;\nalias = DocumentBuilderFactory.newInstance();\n${domParse}`
    ),
  },
  {
    id: 'MutatingHelper',
    description: 'an unknown factory helper invalidates hardening',
    vulnerable: true,
    methods:
      method(`${dbf}\n${doctype()}\nconfigure(f);\n${domParse}`) +
      `\nprivate void configure(DocumentBuilderFactory other) throws Exception { ${doctype('other', 'false')} }`,
  },
  {
    id: 'LiteralAttributeUris',
    description: 'literal external-access property URIs',
    vulnerable: false,
    methods: method(
      `${dbf}\nf.setAttribute("http://javax.xml.XMLConstants/property/accessExternalDTD", "");\nf.setAttribute("http://javax.xml.XMLConstants/property/accessExternalSchema", "");\n${domParse}`
    ),
  },
  {
    id: 'StaticStaxProperty',
    description: 'statically imported StAX property constants',
    vulnerable: false,
    imports: 'import static javax.xml.stream.XMLInputFactory.SUPPORT_DTD;',
    methods: method(
      'XMLInputFactory f = XMLInputFactory.newInstance();\nf.setProperty(SUPPORT_DTD, false);\nf.createXMLStreamReader(new StringReader(xml));'
    ),
  },
  {
    id: 'SwitchConditional',
    description: 'conditional hardening inside unsupported switch control flow',
    vulnerable: true,
    methods: method(
      `${dbf}\nswitch (mode) { case 1: if (flag) { ${doctype()} }\n${domParse}\nbreak; default: break; }`,
      'String xml, int mode, boolean flag'
    ),
  },
  {
    id: 'SingleLineConstant',
    description: 'constant reassignment on the parameter declaration line',
    vulnerable: false,
    methods:
      'public void parseXml(String xml) throws Exception { xml = "<root/>"; DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(xml); }',
  },
]

function source(scenario: Scenario): string {
  return `package xxefixtures;
import javax.xml.parsers.*;
import javax.xml.stream.XMLInputFactory;
import javax.xml.transform.*;
import javax.xml.transform.stream.*;
import javax.xml.validation.*;
import javax.xml.XMLConstants;
import org.xml.sax.*;
import org.xml.sax.helpers.XMLReaderFactory;
import org.dom4j.io.SAXReader;
import org.jdom2.input.SAXBuilder;
import java.io.*;
${scenario.imports ?? ''}
public class ${scenario.id} {
${scenario.methods}
}
${scenario.extra ?? ''}
`
}

function scan(root: string, name: string, cases: Scenario[], extra: string[]): Result[] {
  const input = path.join(root, name, 'source'),
    report = path.join(root, name, 'output')
  fs.mkdirSync(input, { recursive: true })
  for (const scenario of cases) fs.writeFileSync(path.join(input, `${scenario.id}.java`), source(scenario))
  const args = [
    '--require',
    require.resolve('tsx/cjs'),
    path.join(ROOT, 'src/main.ts'),
    '--sourcePath',
    input,
    '--language',
    'java',
    '--report',
    report,
    '--workerCount',
    '0',
    ...extra,
  ]
  let log: string
  try {
    log = execFileSync(process.execPath, args, {
      cwd: ROOT,
      encoding: 'utf8',
      timeout: 180000,
      maxBuffer: 16 * 1024 * 1024,
    })
  } catch (error: any) {
    throw new Error(`CLI scan ${name} failed:\n${error.stdout ?? ''}\n${error.stderr ?? ''}`)
  }
  fs.writeFileSync(path.join(root, name, 'scan.log'), log)
  assert.ok(!/Error occur(?:r)?ed|parse failed/i.test(log), log)
  const sarif = path.join(report, 'report.sarif')
  if (!fs.existsSync(sarif)) return []
  return JSON.parse(fs.readFileSync(sarif, 'utf8')).runs.flatMap((run: { results?: Result[] }) => run.results ?? [])
}

function forCase(results: Result[], scenario: Scenario): Result[] {
  return results.filter((r) =>
    (r.locations?.[0]?.physicalLocation?.artifactLocation?.uri ?? '')
      .replace(/\\/g, '/')
      .endsWith(`/${scenario.id}.java`)
  )
}

function assertTrace(result: Result): void {
  const steps = result.codeFlows?.[0]?.threadFlows?.[0]?.locations ?? []
  assert.ok(steps.length >= 2, 'Expected an actual taint code flow')
  const snippets = steps.map((step) => step.location?.physicalLocation?.region?.snippet?.text ?? '')
  assert.ok(snippets[0].includes('SOURCE:'), snippets.join('\n'))
  assert.ok(snippets[snippets.length - 1].includes('SINK:'), snippets.join('\n'))
  assert.ok(result.sinkInfo?.sinkAttribute?.includes('CWE-611'))
}

describe('Guard-aware Java XML external entity checker', function () {
  this.timeout(240000)
  let root: string
  let results: Result[]
  before(() => {
    root = process.env.YASA_XXE_TEST_OUTPUT || fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-java-xxe-'))
    fs.mkdirSync(root, { recursive: true })
    results = scan(root, 'configured', scenarios, [
      '--checkerPackIds',
      'taint-flow-java-xxe',
      '--ruleConfigFile',
      RULES,
    ])
  })
  after(() => {
    if (root && !process.env.YASA_XXE_TEST_OUTPUT) fs.rmSync(root, { recursive: true, force: true })
  })
  for (const scenario of scenarios) {
    it(`${scenario.vulnerable ? 'detects' : 'accepts'} ${scenario.description}`, () => {
      const findings = forCase(results, scenario)
      if (scenario.vulnerable) {
        assert.ok(findings.length > 0, `Missing finding: ${scenario.id}`)
        findings.forEach(assertTrace)
      } else assert.strictEqual(findings.length, 0, `Unexpected finding: ${scenario.id}`)
    })
  }
  it('reports only the early parser when one factory produces unsafe and hardened snapshots', () => {
    const findings = forCase(results, scenarios.find((s) => s.id === 'MixedCreation')!)
    assert.ok(findings.length > 0)
    for (const finding of findings) {
      const steps = finding.codeFlows?.[0]?.threadFlows?.[0]?.locations ?? []
      assert.ok(steps[steps.length - 1].location?.physicalLocation?.region?.snippet?.text?.includes('early.parse'))
    }
  })
  it('uses --checkerIds built-ins without a rule file or pack', () => {
    const cases = scenarios.filter((s) =>
      ['Dom', 'HelperArgument', 'Servlet', 'DoctypeGuard', 'LateCreation'].includes(s.id)
    )
    const builtins = scan(root, 'builtins', cases, ['--checkerIds', CHECKER])
    for (const scenario of cases)
      assert.strictEqual(forCase(builtins, scenario).length > 0, scenario.vulnerable, scenario.id)
    builtins.forEach(assertTrace)
  })
  it('honors ONLY_CUSTOM entries and explicitly scoped input sources', () => {
    const selected = scenarios.find((s) => s.id === 'HelperArgument')!
    const excluded = scenarios.find((s) => s.id === 'Dom')!
    const config = JSON.parse(fs.readFileSync(RULES, 'utf8'))
    config[0].entrypoints = [
      { packageName: 'xxefixtures.HelperArgument', functionName: 'parseXml', filePath: '/HelperArgument.java' },
    ]
    config[0].sources = { TaintSource: [{ path: 'xml', scopeFunc: 'parseXml', scopeFile: '/HelperArgument.java' }] }
    const file = path.join(root, 'custom-rules.json')
    fs.writeFileSync(file, JSON.stringify(config))
    const custom = scan(
      root,
      'custom',
      [selected, excluded],
      ['--checkerIds', CHECKER, '--entrypointMode', 'ONLY_CUSTOM', '--ruleConfigFile', file]
    )
    assert.ok(forCase(custom, selected).length > 0)
    assert.strictEqual(forCase(custom, excluded).length, 0)
    custom.forEach(assertTrace)
  })
  it('uses pack built-ins without an external rule file', () => {
    const cases = scenarios.filter((s) => ['Dom', 'HelperArgument', 'DoctypeGuard'].includes(s.id))
    const builtins = scan(root, 'pack-builtins', cases, ['--checkerPackIds', 'taint-flow-java-xxe'])
    for (const scenario of cases)
      assert.strictEqual(forCase(builtins, scenario).length > 0, scenario.vulnerable, scenario.id)
    builtins.forEach(assertTrace)
  })
  it('keeps fallback sinks reachable after pack initialization reloads a custom rule file', () => {
    const selected = scenarios.find((s) => s.id === 'HelperArgument')!
    const config = [
      {
        checkerIds: [CHECKER],
        entrypoints: [
          { packageName: 'xxefixtures.HelperArgument', functionName: 'parseXml', filePath: '/HelperArgument.java' },
        ],
        sources: { TaintSource: [{ path: 'xml', scopeFunc: 'parseXml', scopeFile: '/HelperArgument.java' }] },
      },
    ]
    const file = path.join(root, 'custom-fallback.json')
    fs.writeFileSync(file, JSON.stringify(config))
    const custom = scan(
      root,
      'custom-fallback',
      [selected],
      ['--checkerPackIds', 'taint-flow-java-xxe', '--entrypointMode', 'ONLY_CUSTOM', '--ruleConfigFile', file]
    )
    assert.ok(forCase(custom, selected).length > 0)
    custom.forEach(assertTrace)
  })
  it('does not infer public parameter sources in ONLY_CUSTOM mode', () => {
    const selected = scenarios.find((s) => s.id === 'Dom')!
    const config = JSON.parse(fs.readFileSync(RULES, 'utf8'))
    config[0].entrypoints = [{ packageName: 'xxefixtures.Dom', functionName: 'parseXml', filePath: '/Dom.java' }]
    const file = path.join(root, 'custom-no-sources.json')
    fs.writeFileSync(file, JSON.stringify(config))
    assert.strictEqual(
      scan(
        root,
        'custom-no-sources',
        [selected],
        ['--checkerIds', CHECKER, '--entrypointMode', 'ONLY_CUSTOM', '--ruleConfigFile', file]
      ).length,
      0
    )
  })
  it('keeps default packs unchanged and registrations at the reserved anchors', () => {
    const checkers = JSON.parse(fs.readFileSync(path.join(ROOT, 'resource/checker/checker-config.json'), 'utf8'))
    const packs = JSON.parse(fs.readFileSync(path.join(ROOT, 'resource/checker/checker-pack-config.json'), 'utf8'))
    assert.strictEqual(checkers[checkers.findIndex((c: any) => c.checkerId === 'callgraph') + 1].checkerId, CHECKER)
    assert.strictEqual(
      packs[packs.findIndex((p: any) => p.checkerPackId === 'taint-flow-python-skill-script') + 1].checkerPackId,
      'taint-flow-java-xxe'
    )
    for (const pack of packs.filter((p: any) => p.checkerPackId.endsWith('-default')))
      assert.ok(!pack.checkerIds.includes(CHECKER))
  })
})
