import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { describe, it } from 'mocha'
import {
  CHECKER_ID,
  DEFAULT_RULE_CONFIG,
  scanPythonCryptoXml,
} from '../../src/checker/taint/python/python-crypto-xml-guards'
import type { PythonNode } from '../../src/checker/taint/python/python-crypto-xml-guards'

const Checker = require('../../src/checker/taint/python/python-crypto-xml-guard-checker')
const { loadCryptoXmlRules } = Checker
const Config = require('../../src/config')
const ROOT = path.resolve(__dirname, '../..')
const ARTIFACTS = path.join(ROOT, 'logs/pr53-validation-artifacts')
const RULE_FILE = path.join(ROOT, 'resource/example-rule-config/rule_config_python_crypto_xml_guard.json')
const id = (name: string): PythonNode => ({ type: 'Identifier', name })
const lit = (value: unknown): PythonNode => ({ type: 'Literal', value })
const ref = (name: string): PythonNode =>
  name
    .split('.')
    .reduce(
      (object, name, index) =>
        index === 0 ? id(name) : { type: 'MemberAccess', object, property: id(name), computed: false },
      {} as PythonNode
    )
const array = (elements: PythonNode[]): PythonNode => ({ type: 'TupleExpression', elements })
const dict = (entries: Record<string, PythonNode>): PythonNode => ({
  type: 'ObjectExpression',
  properties: Object.entries(entries).map(([key, value]) => ({ type: 'ObjectProperty', key: lit(key), value })),
})
const assign = (name: string, right: PythonNode): PythonNode => ({
  type: 'AssignmentExpression',
  operator: '=',
  left: ref(name),
  right,
})
const imported = (name: string, alias = name.split('.')[0]): PythonNode => ({
  type: 'VariableDeclaration',
  id: id(alias),
  init: { type: 'ImportExpression', imported: lit(name), from: null },
})
const from = (module: string, name: string, alias = name): PythonNode => ({
  type: 'VariableDeclaration',
  id: id(alias),
  init: { type: 'ImportExpression', from: lit(module), imported: id(name) },
})
const call = (name: string, positional: PythonNode[] = [], keywords: Record<string, PythonNode> = {}): PythonNode => ({
  type: 'CallExpression',
  callee: ref(name),
  arguments: [
    ...positional,
    ...Object.entries(keywords).map(([name, init]) => ({ type: 'VariableDeclaration', id: id(name), init })),
  ],
})
const branch = (consequent: PythonNode[], alternative: PythonNode[] = []): PythonNode => ({
  type: 'IfStatement',
  test: id('flag'),
  consequent: { type: 'ScopedStatement', body: consequent },
  alternative: { type: 'ScopedStatement', body: alternative },
})
const fn = (name: string, parameters: string[], body: PythonNode[]): PythonNode => ({
  type: 'FunctionDefinition',
  id: id(name),
  parameters: parameters.map((name) => ({ type: 'VariableDeclaration', id: id(name) })),
  body: { type: 'ScopedStatement', body },
})

function unit(body: PythonNode[]): PythonNode {
  const root: PythonNode = { type: 'CompileUnit', body, language: 'python' }
  let index = 0
  const locate = (node: PythonNode): void => {
    const number = ++index
    for (const value of Object.values(node)) {
      for (const child of Array.isArray(value) ? value : [value]) if (child?.type) locate(child)
    }
    node.loc = { sourcefile: 'fixture.py', start: { line: number, column: 1 }, end: { line: number, column: 2 } }
    node._meta = { nodehash: `fixture-${number}` }
  }
  locate(root)
  return root
}

const scan = (...body: PythonNode[]) => scanPythonCryptoXml(unit(body))

function newResultManager() {
  const ResultManager = require('../../src/engine/analyzer/common/result-manager')
  return new ResultManager()
}

function nativeSarif(manager: any) {
  const TaintOutputStrategy = require('../../src/checker/common/output/taint-output-strategy')
  return new TaintOutputStrategy().getTaintFlowAsSarif(manager.getFindings().taintflow, [])
}

describe('Python crypto/XML guards (portable, no Python or WSL required)', function () {
  this.timeout(15000)
  for (const name of ['get', 'post', 'put', 'delete', 'request']) {
    it(`reports requests.${name} with a disabled boolean alias`, () => {
      const result = scan(
        imported('requests', 'r'),
        assign('off', lit(false)),
        assign('verify_flag', id('off')),
        call(`r.${name}`, [id('url')], { verify: id('verify_flag') })
      )
      assert.deepStrictEqual(
        result.map((item) => item.rule.cwe),
        ['CWE-295']
      )
    })
  }
  for (const [module, name, keyword] of [
    ['httpx', 'get', 'verify'],
    ['httpx', 'post', 'verify'],
    ['httpx', 'Client', 'verify'],
    ['httpx', 'AsyncClient', 'verify'],
    ['aiohttp', 'ClientSession', 'ssl'],
  ]) {
    it(`reports ${module}.${name} with ${keyword}=False`, () => {
      assert.strictEqual(scan(imported(module), call(`${module}.${name}`, [], { [keyword]: lit(false) })).length, 1)
    })
  }
  it('recognizes imported factories, inline instances, with-style bindings and SSL context aliases', () => {
    const result = scan(
      from('requests', 'Session', 'Factory'),
      from('aiohttp', 'ClientSession'),
      imported('ssl'),
      assign('session', call('Factory')),
      call('session.request', [], { verify: lit(false) }),
      assign('async_session', call('ClientSession')),
      call('async_session.get', [], { ssl: lit(false) }),
      call('ssl._create_unverified_context'),
      assign('ctx', call('ssl.create_default_context')),
      assign('other', id('ctx')),
      assign('other.check_hostname', lit(false)),
      assign('ctx.verify_mode', ref('ssl.CERT_NONE'))
    )
    assert.strictEqual(result.length, 5)
    const inline = call('requests.Session')
    assert.strictEqual(
      scan(imported('requests'), {
        type: 'CallExpression',
        callee: { type: 'MemberAccess', object: inline, property: id('request'), computed: false },
        arguments: [{ type: 'VariableDeclaration', id: id('verify'), init: lit(false) }],
      }).length,
      1
    )
  })
  for (const verify of [undefined, lit(true), lit('/etc/ssl/certs/ca.pem')]) {
    it(`suppresses the safe TLS guard ${verify ? JSON.stringify(verify.value) : 'default'}`, () => {
      assert.strictEqual(
        scan(imported('requests'), call('requests.get', [id('url')], verify ? { verify } : {})).length,
        0
      )
    })
  }
  const jwtCases: Array<[string, Record<string, PythonNode>, boolean]> = [
    ['missing allowlist', {}, true],
    ['tainted allowlist', { algorithms: id('algorithms') }, true],
    ['empty allowlist', { algorithms: array([]) }, true],
    ['mixed none', { algorithms: array([lit('HS256'), lit('NoNe')]) }, true],
    ['signature option', { algorithms: array([lit('RS256')]), options: dict({ verify_signature: lit(false) }) }, true],
    ['unknown options', { algorithms: array([lit('RS256')]), options: id('options') }, true],
    ['unknown verification flag', { algorithms: array([lit('RS256')]), verify: id('flag') }, true],
    ['legacy verify', { algorithms: array([lit('RS256')]), verify: lit(false) }, true],
    ['strict allowlist', { algorithms: array([lit('RS256')]) }, false],
    [
      'enabled verification',
      { algorithms: array([lit('HS256')]), options: dict({ verify_signature: lit(true) }) },
      false,
    ],
  ]
  for (const [label, keywords, unsafe] of jwtCases) {
    it(`handles JWT ${label}`, () =>
      assert.strictEqual(
        scan(imported('jwt'), call('jwt.decode', [id('token'), id('key')], keywords)).length,
        unsafe ? 1 : 0
      ))
  }
  it('tracks dictionary and list aliases and subsequent mutations', () => {
    const result = scan(
      imported('jwt'),
      assign('opts', dict({ verify_signature: lit(true) })),
      assign('alias', id('opts')),
      {
        type: 'AssignmentExpression',
        operator: '=',
        left: { type: 'MemberAccess', object: id('alias'), property: lit('verify_signature'), computed: true },
        right: lit(false),
      },
      assign('algs', array([lit('RS256')])),
      call('algs.append', [lit('none')]),
      call('jwt.decode', [id('token'), id('key')], { options: id('opts'), algorithms: id('algs') })
    )
    assert.strictEqual(result.length, 1)
    assert.strictEqual(
      scan(
        imported('jwt'),
        assign('opts', dict({ verify_signature: lit(true) })),
        call('opts.update', [id('untrusted')]),
        call('jwt.decode', [id('token'), id('key')], { options: id('opts'), algorithms: array([lit('RS256')]) })
      ).length,
      1
    )
  })
  it('requires actual authorization use before reporting get_unverified_header', () => {
    const imports = [imported('jwt')]
    assert.strictEqual(scan(...imports, call('jwt.get_unverified_header', [id('token')])).length, 0)
    assert.strictEqual(
      scan(...imports, assign('claims', call('jwt.get_unverified_header', [id('token')])), {
        type: 'IfStatement',
        test: call('claims.get', [lit('admin')]),
        consequent: { type: 'ScopedStatement', body: [] },
      }).length,
      1
    )
    assert.strictEqual(
      scan(
        ...imports,
        fn(
          'is_authorized',
          ['token'],
          [{ type: 'ReturnStatement', argument: call('jwt.get_unverified_header', [id('token')]) }]
        )
      ).length,
      1
    )
    assert.strictEqual(
      scan(...imports, call('authorize', [call('jwt.get_unverified_header', [id('token')])])).length,
      1
    )
  })
  const parserOptions: Array<Record<string, PythonNode>> = [
    {},
    { resolve_entities: lit(true) },
    { resolve_entities: lit(false), no_network: lit(false) },
  ]
  for (const keywords of parserOptions) {
    it(`reports a legacy-risk XML parser ${Object.keys(keywords).join(',') || 'default'}`, () => {
      assert.strictEqual(scan(from('lxml', 'etree', 'et'), call('et.XMLParser', [], keywords)).length, 1)
    })
  }
  it('suppresses hardened lxml and defusedxml while checking untrusted standard-library XML', () => {
    const safe = { resolve_entities: lit(false), no_network: lit(true), load_dtd: lit(false) }
    assert.strictEqual(
      scan(
        from('lxml', 'etree', 'et'),
        assign('parser', call('et.XMLParser', [], safe)),
        call('et.fromstring', [id('data')], { parser: id('parser') })
      ).length,
      0
    )
    assert.strictEqual(
      scan(from('defusedxml', 'ElementTree', 'SafeET'), call('SafeET.fromstring', [id('data')])).length,
      0
    )
    for (const name of [
      'xml.sax.parseString',
      'xml.dom.pulldom.parseString',
      'xml.etree.ElementTree.fromstring',
      'xml.etree.ElementTree.parse',
      'lxml.etree.parse',
      'lxml.etree.fromstring',
    ]) {
      assert.strictEqual(scan(imported(name.slice(0, name.lastIndexOf('.'))), call(name, [id('data')])).length, 1, name)
    }
    assert.strictEqual(scan(from('xml.etree', 'ElementTree', 'ET'), call('ET.fromstring', [lit('<root/>')])).length, 0)
    assert.strictEqual(scan(from('xml.etree', 'ElementTree', 'ET'), call('ET.parse', [lit('external.xml')])).length, 1)
  })
  for (const name of ['md5', 'sha1']) {
    it(`checks hashlib.${name} and the explicit non-security exemption`, () => {
      assert.strictEqual(scan(imported('hashlib'), call(`hashlib.${name}`, [id('pw')])).length, 1)
      assert.strictEqual(
        scan(
          imported('hashlib'),
          assign('not_security', lit(false)),
          call(`hashlib.${name}`, [id('bytes')], { usedforsecurity: id('not_security') })
        ).length,
        0
      )
      assert.strictEqual(scan(imported('hashlib'), call('hashlib.new', [lit(name), id('pw')])).length, 1)
      assert.strictEqual(
        scan(imported('hashlib'), call('hashlib.new', [lit(name), id('bytes')], { usedforsecurity: lit(false) }))
          .length,
        0
      )
    })
  }
  it('reports legacy ciphers and ECB, while suppressing SHA-256 and GCM', () => {
    assert.strictEqual(scan(imported('hashlib'), call('hashlib.sha256', [id('pw')])).length, 0)
    for (const name of ['DES', 'ARC4', 'Blowfish'])
      assert.strictEqual(scan(from('Crypto.Cipher', name), call(`${name}.new`, [id('key')])).length, 1)
    assert.strictEqual(scan(from('Crypto.Cipher', 'AES'), call('AES.new', [id('key'), ref('AES.MODE_ECB')])).length, 1)
    assert.strictEqual(
      scan(from('Crypto.Cipher', 'AES'), call('AES.new', [id('key')], { mode: ref('AES.MODE_GCM') })).length,
      0
    )
  })
  it('keeps unsafe branch alternatives and separates safe branch state', () => {
    assert.strictEqual(
      scan(
        imported('requests'),
        assign('verify', lit(true)),
        branch([assign('verify', lit(false))]),
        call('requests.get', [], { verify: id('verify') })
      ).length,
      1
    )
    assert.strictEqual(
      scan(
        imported('jwt'),
        assign('algs', array([lit('RS256')])),
        branch([call('algs.append', [lit('none')])]),
        call('jwt.decode', [id('token'), id('key')], { algorithms: id('algs') })
      ).length,
      1
    )
    assert.strictEqual(
      scan(
        imported('requests'),
        assign('verify', lit(false)),
        branch([], [assign('verify', lit(true)), call('requests.get', [], { verify: id('verify') })])
      ).length,
      0
    )
  })
  it('respects parameter, assignment, function, class and file-local shadowing', () => {
    assert.strictEqual(
      scan(imported('requests'), fn('requests', [], []), call('requests.get', [], { verify: lit(false) })).length,
      0
    )
    assert.strictEqual(
      scan(
        imported('requests'),
        { type: 'ClassDefinition', id: id('requests'), body: [] },
        call('requests.get', [], { verify: lit(false) })
      ).length,
      0
    )
    assert.strictEqual(
      scan(imported('requests'), fn('handler', ['requests'], [call('requests.get', [], { verify: lit(false) })]))
        .length,
      0
    )
    assert.strictEqual(
      scan(
        imported('requests'),
        fn('handler', [], [call('requests.get', [], { verify: lit(false) }), assign('requests', id('local'))])
      ).length,
      0
    )
    assert.strictEqual(
      scan(imported('requests'), assign('requests', id('local')), call('requests.get', [], { verify: lit(false) }))
        .length,
      0
    )
    assert.strictEqual(
      scan(
        fn('decode', [], []),
        call('decode', [id('token')]),
        call('session.get', [], { ssl: lit(false) }),
        assign('ctx.check_hostname', lit(false))
      ).length,
      0
    )
    assert.strictEqual(
      scan(imported('requests'), fn('handler', [], [call('requests.get', [], { verify: lit(false) })])).length,
      1
    )
    assert.strictEqual(scan(call('requests.get', [], { verify: lit(false) })).length, 0)
  })
  it('loads identical defaults and example rules without sharing mutable configuration', () => {
    assert.deepStrictEqual(loadCryptoXmlRules(), loadCryptoXmlRules(RULE_FILE))
    assert.deepStrictEqual(JSON.parse(fs.readFileSync(RULE_FILE, 'utf8')), DEFAULT_RULE_CONFIG)
    const changed = loadCryptoXmlRules()
    changed[0].calls.length = 0
    assert.ok(loadCryptoXmlRules()[0].calls.length > 0)
  })
  it('does not truncate findings after a fixed count', () => {
    const result = scan(imported('hashlib'), ...Array.from({ length: 320 }, () => call('hashlib.md5', [id('pw')])))
    assert.strictEqual(result.length, 320)
    assert.ok(result.every((finding) => finding.rule.cwe === 'CWE-328'))
  })
  it('honors empty and custom configurations and rejects malformed/duplicate rules', () => {
    fs.mkdirSync(ARTIFACTS, { recursive: true })
    const filename = path.join(ARTIFACTS, 'configuration-test.json')
    fs.writeFileSync(filename, '[]')
    assert.deepStrictEqual(loadCryptoXmlRules(filename), [])
    fs.writeFileSync(
      filename,
      JSON.stringify([{ checkerIds: CHECKER_ID, cryptoXmlRules: [DEFAULT_RULE_CONFIG[0].cryptoXmlRules[3]] }])
    )
    assert.deepStrictEqual(
      scanPythonCryptoXml(
        unit([imported('requests'), call('requests.get', [], { verify: lit(false) })]),
        loadCryptoXmlRules(filename)
      ),
      []
    )
    for (const config of [
      {},
      [{ checkerIds: [CHECKER_ID] }],
      [{ checkerIds: [CHECKER_ID], cryptoXmlRules: [{ id: 'bad' }] }],
      [
        {
          checkerIds: [CHECKER_ID],
          cryptoXmlRules: [DEFAULT_RULE_CONFIG[0].cryptoXmlRules[0], DEFAULT_RULE_CONFIG[0].cryptoXmlRules[0]],
        },
      ],
    ]) {
      fs.writeFileSync(filename, JSON.stringify(config))
      assert.throws(() => loadCryptoXmlRules(filename))
    }
  })
  it('emits identical native SARIF 2.1.0 with every required CWE and isolates files', () => {
    const original = { analyzer: Config.analyzer, ruleConfigFile: Config.ruleConfigFile }
    try {
      Config.analyzer = 'PythonAnalyzer'
      const root = unit([
        imported('requests'),
        imported('jwt'),
        imported('hashlib'),
        from('lxml', 'etree'),
        from('Crypto.Cipher', 'AES'),
        call('requests.get', [], { verify: lit(false) }),
        call('jwt.decode', [id('token')]),
        call('hashlib.md5', [id('pw')]),
        call('etree.fromstring', [id('data')]),
        call('AES.new', [id('key'), ref('AES.MODE_ECB')]),
      ])
      const run = (config: string, retainedOnly = true) => {
        Config.ruleConfigFile = config
        const manager = newResultManager()
        const checker = new Checker(manager)
        assert.strictEqual(checker.getCheckerId(), CHECKER_ID)
        checker.triggerAtStartOfAnalyze({
          pyAstParseManager: retainedOnly
            ? {}
            : {
                'fixture.py': root,
              },
          fileManager: {
            'fixture.py': { astNode: root },
            'other.py': { astNode: unit([call('requests.get', [], { verify: lit(false) })]) },
          },
        })
        return nativeSarif(manager)
      }
      const fallback = run('')
      assert.deepStrictEqual(fallback, run(RULE_FILE))
      assert.deepStrictEqual(fallback, run('', false), 'Retained trees and overlapping parser trees are scanned once')
      assert.strictEqual(fallback.version, '2.1.0')
      assert.deepStrictEqual(
        new Set(fallback.runs[0].results.map((item: any) => item.sinkInfo.cwe)),
        new Set(['CWE-295', 'CWE-347', 'CWE-611', 'CWE-328', 'CWE-327'])
      )
      assert.strictEqual(fallback.runs[0].results.length, 5)
    } finally {
      Object.assign(Config, original)
    }
  })
  it('provides an empty SARIF result set for safe-only retained UASTs', () => {
    const original = { analyzer: Config.analyzer, ruleConfigFile: Config.ruleConfigFile }
    try {
      Config.analyzer = 'PythonAnalyzer'
      Config.ruleConfigFile = ''
      const manager = newResultManager()
      new Checker(manager).triggerAtStartOfAnalyze({
        pyAstParseManager: {},
        fileManager: {
          'safe.py': { astNode: unit([imported('requests'), call('requests.get', [], { verify: lit(true) })]) },
        },
      })
      assert.deepStrictEqual(nativeSarif(manager).runs[0].results, [])
    } finally {
      Object.assign(Config, original)
    }
  })
})

const live = process.env.YASA_CRYPTO_XML_LIVE === '1' ? describe : describe.skip
live('Python crypto/XML live uast4py v0.2.22 CLI SARIF parity', function () {
  this.timeout(360000)
  it('checks real Python UAST, exact locations, safe guards, and complete fallback/configured report equality', () => {
    assert.notStrictEqual(
      process.platform,
      'win32',
      'Run this opt-in integration suite in WSL/Linux; portable tests need no WSL'
    )
    const sdk = process.env.UAST_SDK_PATH
    assert.ok(
      sdk && fs.existsSync(path.join(sdk, 'uast4py/uast4py')),
      'Set UAST_SDK_PATH to the SDK directory containing uast4py v0.2.22'
    )
    const fixture = path.join(ARTIFACTS, 'live-source')
    fs.mkdirSync(fixture, { recursive: true })
    const lines = [
      'import requests as r',
      'import httpx',
      'import aiohttp',
      'import ssl',
      'import jwt',
      'import hashlib',
      'from lxml import etree as et',
      'from defusedxml import ElementTree as SafeET',
      'from xml.etree import ElementTree as ET',
      'from xml.sax import parseString',
      'from xml.dom import pulldom',
      'from Crypto.Cipher import AES, DES, ARC4, Blowfish',
      'disabled = False',
      'def handler(data, token, key, algorithms):',
      '    r.get(data, verify=disabled) # BAD_TLS',
      '    r.post(data, verify=False) # BAD_TLS',
      '    r.put(data, verify=False) # BAD_TLS',
      '    r.delete(data, verify=False) # BAD_TLS',
      '    r.request("GET", data, verify=False) # BAD_TLS',
      '    with r.Session() as session:',
      '        session.request("GET", data, verify=disabled) # BAD_TLS',
      '    httpx.get(data, verify=False) # BAD_TLS',
      '    httpx.post(data, verify=False) # BAD_TLS',
      '    httpx.Client(verify=False) # BAD_TLS',
      '    httpx.AsyncClient(verify=False) # BAD_TLS',
      '    client = aiohttp.ClientSession()',
      '    client.get(data, ssl=False) # BAD_TLS',
      '    aiohttp.ClientSession(ssl=False) # BAD_TLS',
      '    ssl._create_unverified_context() # BAD_TLS',
      '    ctx = ssl.create_default_context()',
      '    ctx.check_hostname = disabled # BAD_TLS',
      '    ctx.verify_mode = ssl.CERT_NONE # BAD_TLS',
      '    jwt.decode(token, key, options={"verify_signature": False}, algorithms=["RS256"]) # BAD_JWT',
      '    jwt.decode(token, key, verify=False, algorithms=["RS256"]) # BAD_JWT',
      '    jwt.decode(token, key, algorithms=["HS256", "NoNe"]) # BAD_JWT',
      '    jwt.decode(token, key) # BAD_JWT',
      '    jwt.decode(token, key, algorithms=algorithms) # BAD_JWT',
      '    jwt.decode(token, key, algorithms=["RS256"], options=data) # BAD_JWT',
      '    opts = {"verify_signature": True}',
      '    opts_alias = opts',
      '    opts_alias["verify_signature"] = disabled',
      '    jwt.decode(token, key, algorithms=["RS256"], options=opts) # BAD_JWT',
      '    algs = ["RS256"]',
      '    algs.append("none")',
      '    jwt.decode(token, key, algorithms=algs) # BAD_JWT',
      '    claims = jwt.get_unverified_header(token)',
      '    if claims.get("admin"): # BAD_JWT',
      '        pass',
      '    et.XMLParser(resolve_entities=True) # BAD_XML',
      '    et.XMLParser() # BAD_XML',
      '    et.XMLParser(resolve_entities=False, no_network=False) # BAD_XML',
      '    et.fromstring(data) # BAD_XML',
      '    et.parse(data) # BAD_XML',
      '    parseString(data, object()) # BAD_XML',
      '    pulldom.parseString(data) # BAD_XML',
      '    ET.fromstring(data) # BAD_XML',
      '    ET.parse(data) # BAD_XML',
      '    hashlib.md5(data) # BAD_HASH',
      '    hashlib.sha1(data) # BAD_HASH',
      '    hashlib.new("md5", data) # BAD_HASH',
      '    hashlib.new("sha1", data) # BAD_HASH',
      '    DES.new(key) # BAD_CIPHER',
      '    ARC4.new(key) # BAD_CIPHER',
      '    Blowfish.new(key) # BAD_CIPHER',
      '    AES.new(key, AES.MODE_ECB) # BAD_CIPHER',
      '    r.get(data)',
      '    r.get(data, verify=True)',
      '    r.get(data, verify="/etc/ssl/certs/ca.pem")',
      '    jwt.decode(token, key, algorithms=["RS256"])',
      '    jwt.get_unverified_header(token)',
      '    hardened = et.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)',
      '    et.fromstring(data, parser=hardened)',
      '    SafeET.fromstring(data)',
      '    hashlib.sha256(data)',
      '    hashlib.md5(data, usedforsecurity=False)',
      '    hashlib.new("sha1", data, usedforsecurity=False)',
      '    AES.new(key, AES.MODE_GCM)',
    ]
    fs.writeFileSync(path.join(fixture, 'security_policy.py'), lines.join('\n') + '\n')
    const reports = ['', RULE_FILE].map((ruleFile, index) => {
      const reportDir = path.join(ARTIFACTS, `live-report-${index}`)
      const entry = path.resolve(ROOT, process.env.YASA_CRYPTO_XML_CLI_ENTRY ?? 'src/main.ts')
      const args = [
        ...(entry.endsWith('.ts') ? ['--require', 'tsx/cjs'] : []),
        entry,
        fixture,
        '--analyzer',
        'PythonAnalyzer',
        '--checkerIds',
        CHECKER_ID,
        '--uastSDKPath',
        sdk!,
        '--report',
        reportDir,
      ]
      if (ruleFile) args.push('--ruleConfigFile', ruleFile)
      const run = spawnSync(process.execPath, args, {
        cwd: ROOT,
        encoding: 'utf8',
        timeout: 180000,
        maxBuffer: 32 * 1024 * 1024,
      })
      fs.writeFileSync(path.join(ARTIFACTS, `live-cli-${index}.log`), `${run.stdout ?? ''}\n${run.stderr ?? ''}`)
      assert.ifError(run.error)
      assert.strictEqual(run.status, 0, `CLI failed; inspect live-cli-${index}.log`)
      assert.ok(
        !/Error occured in:|No checker loaded successfully|parsePackage error/.test(run.stdout + run.stderr),
        'CLI logged an analysis failure'
      )
      return JSON.parse(fs.readFileSync(path.join(reportDir, 'report.sarif'), 'utf8'))
    })
    assert.deepStrictEqual(reports[0], reports[1], 'Full SARIF equality: no sorting, field stripping or normalization')
    assert.strictEqual(reports[0].version, '2.1.0')
    const expected: Array<[number, string]> = lines.flatMap((line, index) => {
      const marker = line.match(/# BAD_(TLS|JWT|XML|HASH|CIPHER)/)?.[1]
      const cwe = { TLS: 'CWE-295', JWT: 'CWE-347', XML: 'CWE-611', HASH: 'CWE-328', CIPHER: 'CWE-327' }[marker ?? '']
      return cwe ? [[index + 1, cwe] as [number, string]] : []
    })
    const actual = reports[0].runs[0].results.map((result: any) => {
      const location = result.locations[0].physicalLocation
      assert.ok(location.artifactLocation.uri.endsWith('security_policy.py'))
      assert.ok(location.region.startColumn > 0)
      assert.ok(result.message.text.includes(result.sinkInfo.cwe))
      return [location.region.startLine, result.sinkInfo.cwe]
    })
    assert.deepStrictEqual(actual, expected)
    fs.writeFileSync(
      path.join(ARTIFACTS, 'live-exact-expectations.json'),
      JSON.stringify({ expected, actual }, null, 2)
    )
  })
})
