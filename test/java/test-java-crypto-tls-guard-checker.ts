import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { before, describe, it } from 'mocha'
import {
  DEFAULT_JAVA_CRYPTO_TLS_RULE,
  JAVA_CRYPTO_TLS_CHECKER_ID,
  JavaCryptoTlsGuardAnalysis,
  cryptoName,
  walkCryptoAst,
  type CryptoDecision,
  type CryptoNode,
} from '../../src/checker/taint/java/java-crypto-tls-guards'

const Builder = require('../../src/engine/parser/java/java-ast-builder')
const ROOT = path.resolve(__dirname, '../..')
const ARTIFACTS = path.join(ROOT, 'logs/pr52-validation-artifacts')
const RULE_FILE = path.join(ROOT, 'resource/example-rule-config/rule_config_java_crypto_tls_guard.json')
const IMPORTS = `
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.security.cert.CertificateException;
import java.util.Random;
import java.util.Set;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.X509TrustManager;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.servlet.http.HttpServletRequest;
import org.apache.commons.codec.digest.DigestUtils;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.GetMapping;
`

interface Case {
  name: string
  body: string
  cwes: string[]
}
const CASES: Case[] = []
function example(name: string, body: string, ...cwes: string[]): void {
  CASES.push({ name, body, cwes })
}
for (const [index, algorithm] of [
  'DES',
  'des/CBC/PKCS5Padding',
  'DESede',
  '3DES',
  'RC2',
  'RC4',
  'ARCFOUR',
  'Blowfish',
  'AES',
  'aEs/eCb/PKCS5Padding',
  'RSA/ECB/NoPadding',
  'RSA/ECB/PKCS1Padding',
].entries())
  example(`weakCipher${index}`, `Cipher.getInstance("${algorithm}");`, 'CWE-327')
for (const [index, algorithm] of ['MD2', 'MD4', 'MD5', 'md5', 'SHA', 'SHA-1', 'SHA1'].entries())
  example(`weakDigest${index}`, `MessageDigest.getInstance("${algorithm}");`, 'CWE-328')
for (const [index, protocol] of ['SSL', 'SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.0', 'tlsV1.1'].entries())
  example(`weakProtocol${index}`, `SSLContext.getInstance("${protocol}");`, 'CWE-295', 'CWE-327')
for (const [index, algorithm] of ['AES/GCM/NoPadding', 'AES/CBC/PKCS5Padding'].entries())
  example(
    `strongCipher${index}`,
    `Cipher.getInstance("${algorithm}"); byte[] iv = new byte[16]; new SecureRandom().nextBytes(iv); new IvParameterSpec(iv);`
  )
for (const [index, algorithm] of ['SHA-256', 'SHA-384', 'SHA-512', 'SHA3-256'].entries())
  example(`strongDigest${index}`, `MessageDigest.getInstance("${algorithm}");`)
for (const [index, protocol] of ['TLS', 'TLSv1.2', 'TLSv1.3'].entries())
  example(`strongProtocol${index}`, `SSLContext.getInstance("${protocol}");`)

example('commonsMd5', 'DigestUtils.md5Hex(raw);', 'CWE-328')
example('commonsSha1', 'DigestUtils.sha1Hex("fixed");', 'CWE-328')
example('taintedCipher', 'Cipher.getInstance(raw);', 'CWE-327')
example('taintedDigest', 'MessageDigest.getInstance(raw);', 'CWE-328')
example('taintedTls', 'SSLContext.getInstance(raw);', 'CWE-295', 'CWE-327')
example('aliasTaint', 'String choice = raw; Cipher.getInstance(choice);', 'CWE-327')
example('qualifiedCipher', 'javax.crypto.Cipher.getInstance("DES");', 'CWE-327')
example('foldedCipher', 'String choice = "A" + "ES"; Cipher.getInstance(choice);', 'CWE-327')
example(
  'strongRejectingAllowlist',
  'if (!Set.of("AES/GCM/NoPadding", "AES/CBC/PKCS5Padding").contains(raw)) throw new SecurityException(); Cipher.getInstance(raw);'
)
example('strongReturningAllowlist', 'if (!"SHA-256".equals(raw)) return; MessageDigest.getInstance(raw);')
example('strongPositiveBranch', 'if ("AES/GCM/NoPadding".equals(raw)) { Cipher.getInstance(raw); }')
example(
  'strongOrAllowlist',
  'if (!("SHA-256".equals(raw) || "SHA-512".equals(raw))) return; MessageDigest.getInstance(raw);'
)
example('strongIgnoreCase', 'if (!raw.equalsIgnoreCase("SHA-384")) return; MessageDigest.getInstance(raw);')
example(
  'weakAllowlist',
  'if (!Set.of("DES", "AES/GCM/NoPadding").contains(raw)) return; Cipher.getInstance(raw);',
  'CWE-327'
)
example('partialGuard', 'if (!raw.startsWith("AES/")) return; Cipher.getInstance(raw);', 'CWE-327')
example(
  'dynamicAllowlist',
  'if (!Set.of(request.getHeader("allowed")).contains(raw)) return; Cipher.getInstance(raw);',
  'CWE-327'
)
example(
  'wrongSubject',
  'String other = request.getHeader("other"); if (!"SHA-256".equals(other)) return; MessageDigest.getInstance(raw);',
  'CWE-328'
)
example('lateGuard', 'MessageDigest.getInstance(raw); if (!"SHA-256".equals(raw)) return;', 'CWE-328')
example(
  'nonterminatingGuard',
  'if (!"SHA-256".equals(raw)) System.out.println(raw); MessageDigest.getInstance(raw);',
  'CWE-328'
)
example(
  'reassignedGuard',
  'if (!"SHA-256".equals(raw)) return; raw = request.getHeader("replacement"); MessageDigest.getInstance(raw);',
  'CWE-328'
)
example('siblingGuard', 'if (flag) { if (!"SHA-256".equals(raw)) return; } MessageDigest.getInstance(raw);', 'CWE-328')
example('weakAfterStrong', 'if (!"AES/GCM/NoPadding".equals(raw)) return; Cipher.getInstance("DES");', 'CWE-327')
example(
  'branchWeakLiteral',
  'String choice = "SHA-256"; if (flag) choice = "MD5"; MessageDigest.getInstance(choice);',
  'CWE-328'
)
example(
  'caughtGuard',
  'try { if (!"SHA-256".equals(raw)) throw new SecurityException(); } catch (Exception e) {} MessageDigest.getInstance(raw);',
  'CWE-328'
)
example(
  'loopReassignment',
  'if (!"SHA-256".equals(raw)) return; while (flag) { MessageDigest.getInstance(raw); raw = request.getHeader("replacement"); }',
  'CWE-328'
)
example(
  'loopWeakLiteral',
  'String choice = "SHA-256"; while (flag) { MessageDigest.getInstance(choice); choice = "MD5"; }',
  'CWE-328'
)
example('hardcodedStringIv', 'new IvParameterSpec("constant-vector!".getBytes());', 'CWE-329')
example('hardcodedArrayIv', 'byte[] iv = new byte[]{1,2,3,4}; new IvParameterSpec(iv);', 'CWE-329')
example('hardcodedGcmIv', 'new GCMParameterSpec(128, new byte[]{1,2,3,4});', 'CWE-329')
example('zeroIv', 'new IvParameterSpec(new byte[16]);', 'CWE-329')
example('hardcodedSalt', 'new PBEParameterSpec("static-salt".getBytes(), 100000);', 'CWE-329')
example('hardcodedPbkdfSalt', 'new PBEKeySpec(password, "static-salt".getBytes(), 100000, 256);', 'CWE-329')
example(
  'secureIv',
  'byte[] iv = new byte[12]; SecureRandom rng = new SecureRandom(); rng.nextBytes(iv); new GCMParameterSpec(128, iv);'
)
example(
  'secureIvAlias',
  'byte[] iv = new byte[12]; byte[] alias = iv; new SecureRandom().nextBytes(alias); new GCMParameterSpec(128, iv);'
)
example(
  'conditionalSecureIv',
  'byte[] iv = new byte[12]; if (flag) new SecureRandom().nextBytes(iv); new GCMParameterSpec(128, iv);',
  'CWE-329'
)
example(
  'secureSalt',
  'byte[] salt = new byte[16]; new SecureRandom().nextBytes(salt); new PBEParameterSpec(salt, 100000);'
)
example(
  'strongCipherStaticIv',
  'Cipher.getInstance("AES/GCM/NoPadding"); new GCMParameterSpec(128, "constant-vector!".getBytes());',
  'CWE-329'
)
example(
  'weakCipherSecureIv',
  'byte[] iv = new byte[16]; new SecureRandom().nextBytes(iv); Cipher.getInstance("DES"); new IvParameterSpec(iv);',
  'CWE-327'
)
example('randomToken', 'String token = Long.toHexString(new Random().nextLong());', 'CWE-330')
example('mathNonce', 'double nonce = Math.random();', 'CWE-330')
example(
  'randomIv',
  'byte[] iv = new byte[16]; Random rng = new Random(); rng.nextBytes(iv); new IvParameterSpec(iv);',
  'CWE-330'
)
example(
  'randomKey',
  'byte[] material = new byte[16]; new Random().nextBytes(material); new SecretKeySpec(material, "AES");',
  'CWE-330'
)
example(
  'randomSalt',
  'byte[] salt = new byte[16]; new Random().nextBytes(salt); new PBEParameterSpec(salt, 100000);',
  'CWE-330'
)
example('secureToken', 'byte[] token = new byte[32]; new SecureRandom().nextBytes(token);')
example(
  'secureSubtype',
  'Random rng = new SecureRandom(); byte[] iv = new byte[16]; rng.nextBytes(iv); new IvParameterSpec(iv);'
)
example('nonsecurityRandom', 'Random rng = new Random(); int diceRoll = rng.nextInt(6); double sample = Math.random();')
example(
  'unconditionalHostname',
  'HostnameVerifier verifier = new HostnameVerifier() { public boolean verify(String h, SSLSession s) { return true; } };',
  'CWE-295'
)
example('lambdaHostname', 'HostnameVerifier verifier = (h, s) -> true;', 'CWE-295')
example(
  'delegateHostname',
  'HostnameVerifier verifier = (h, s) -> HttpsURLConnection.getDefaultHostnameVerifier().verify(h, s);'
)
example('comparedHostname', 'HostnameVerifier verifier = (h, s) -> "api.example.com".equals(h);')
example(
  'emptyTrust',
  'X509TrustManager trust = new X509TrustManager() { public void checkServerTrusted(X509Certificate[] c, String a) {} };',
  'CWE-295'
)
example(
  'loggingTrust',
  'X509TrustManager trust = new X509TrustManager() { public void checkServerTrusted(X509Certificate[] c, String a) { System.out.println(a); } };',
  'CWE-295'
)
example(
  'delegateTrust',
  'X509TrustManager trust = new X509TrustManager() { public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException { delegate.checkServerTrusted(c, a); } };'
)
example(
  'throwingTrust',
  'X509TrustManager trust = new X509TrustManager() { public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException { throw new CertificateException(); } };'
)
example(
  'swallowedTrust',
  'X509TrustManager trust = new X509TrustManager() { public void checkServerTrusted(X509Certificate[] c, String a) { try { delegate.checkServerTrusted(c, a); } catch (CertificateException e) {} } };',
  'CWE-295'
)
example(
  'earlyReturnTrust',
  'X509TrustManager trust = new X509TrustManager() { public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException { if (flag) return; delegate.checkServerTrusted(c, a); } };',
  'CWE-295'
)

function parse(source: string, name = 'CryptoFixture.java'): CryptoNode {
  const ast = Builder.parseSingleFile(source, { sourcefile: name })
  assert.strictEqual(ast?.type, 'CompileUnit', 'must parse actual Java UAST')
  return ast
}
function method(item: Case): string {
  return `@GetMapping("/${item.name}")
  public void ${item.name}(HttpServletRequest request, X509TrustManager delegate, boolean flag,
      char[] password) throws Exception {
    String raw = request.getParameter("algorithm");
    ${item.body}
  }`
}
function reported(ast: CryptoNode): CryptoDecision[] {
  return [...new JavaCryptoTlsGuardAnalysis().analyze(ast).decisions.values()].flat().filter((item) => item.report)
}
function cwes(decisions: CryptoDecision[]): string[] {
  return [...new Set(decisions.flatMap((item) => item.cwe.split(',')))].sort()
}

const ENGINE_METHODS = [
  { name: 'cipherHelper', cwes: ['CWE-327'], body: 'Cipher.getInstance(algorithm);' },
  { name: 'digestHelper', cwes: ['CWE-328'], body: 'MessageDigest.getInstance(algorithm);' },
  {
    name: 'guardedHelper',
    cwes: [],
    body: 'if (!"SHA-256".equals(algorithm)) return; MessageDigest.getInstance(algorithm);',
  },
]
function engineFixture(): string {
  return `${IMPORTS}\n@RestController class EngineFixture {\n${ENGINE_METHODS.map(
    (item) => `
    @GetMapping("/${item.name}")
    public void entry_${item.name}(HttpServletRequest request) throws Exception {
      ${item.name}(request.getParameter("algorithm"));
    }
    void ${item.name}(String algorithm) throws Exception { ${item.body} }
  `
  ).join('\n')}\n}`
}

describe('Java crypto/TLS guards: real Java UAST', () => {
  for (const item of CASES)
    it(`${item.name}: ${item.cwes.length ? 'reports ' + item.cwes.join('/') : 'suppresses'}`, () => {
      assert.deepStrictEqual(
        cwes(reported(parse(`${IMPORTS} class Fixture { ${method(item)} }`))),
        [...item.cwes].sort()
      )
    })

  it('keeps fallback and standalone rule configuration structurally identical', () => {
    assert.deepStrictEqual(JSON.parse(fs.readFileSync(RULE_FILE, 'utf8')), [DEFAULT_JAVA_CRYPTO_TLS_RULE])
    const Checker = require('../../src/checker/taint/java/java-crypto-tls-guard-checker')
    const checker = new Checker({})
    assert.deepStrictEqual(checker.checkerRuleConfigContent, DEFAULT_JAVA_CRYPTO_TLS_RULE)
    checker.checkerRuleConfigContent.cryptoTls.weakDigests.push('TEST-ONLY')
    assert.ok(!DEFAULT_JAVA_CRYPTO_TLS_RULE.cryptoTls.weakDigests.includes('TEST-ONLY'))
  })
  it('honors explicitly empty sink configuration', () => {
    const ast = parse(`${IMPORTS} class F { void f() throws Exception { Cipher.getInstance("DES"); } }`)
    const analysis = new JavaCryptoTlsGuardAnalysis({
      ...DEFAULT_JAVA_CRYPTO_TLS_RULE,
      sinks: { FuncCallTaintSink: [] },
    }).analyze(ast)
    assert.strictEqual(analysis.decisions.size, 0)
  })
  it('isolates explicitly configured rules and preserves an empty configured sink list', () => {
    const Rules = require('../../src/checker/common/rules-basic-handler')
    const Checker = require('../../src/checker/taint/java/java-crypto-tls-guard-checker')
    const rules = Rules.getRules()
    const configured = JSON.parse(JSON.stringify(DEFAULT_JAVA_CRYPTO_TLS_RULE))
    configured.sinks.FuncCallTaintSink = []
    rules.push(configured)
    try {
      const checker = new Checker({})
      assert.deepStrictEqual(checker.checkerRuleConfigContent.sinks.FuncCallTaintSink, [])
      checker.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource[0].kind = 'PRIVATE'
      checker.checkerRuleConfigContent.cryptoTls.weakDigests.push('PRIVATE')
      assert.strictEqual(configured.sources.FuncCallReturnValueTaintSource[0].kind, 'JAVA_INPUT')
      assert.ok(!configured.cryptoTls.weakDigests.includes('PRIVATE'))
    } finally {
      rules.pop()
    }
  })
  it('supports explicit and wildcard static imports', () => {
    for (const suffix of ['getInstance', '*']) {
      const ast = parse(
        `import static javax.crypto.Cipher.${suffix}; class F { void f() throws Exception { getInstance("DES"); } }`
      )
      assert.deepStrictEqual(cwes(reported(ast)), ['CWE-327'])
    }
  })
  it('does not confuse a local class, unrelated import, or shadowing variable with Cipher', () => {
    for (const source of [
      'class Cipher { static void getInstance(String a) {} } class F { void f() { Cipher.getInstance("DES"); } }',
      'import demo.Cipher; class F { void f() { Cipher.getInstance("DES"); } }',
      'import javax.crypto.Cipher; class F { void f(Custom Cipher) { Cipher.getInstance("DES"); } }',
    ])
      assert.strictEqual(reported(parse(source)).length, 0)
  })
  it('tracks class-field literal IVs and named trust-manager implementations', () => {
    const ast = parse(`${IMPORTS} class F implements X509TrustManager {
      static final byte[] VECTOR = "constant-vector!".getBytes();
      void f() { new IvParameterSpec(VECTOR); }
      public void checkServerTrusted(X509Certificate[] c, String a) {}
    }`)
    assert.deepStrictEqual(cwes(reported(ast)), ['CWE-295', 'CWE-329'])
  })
  it('keeps enum UAST checks out of CLI fixtures and rejects enum-name validation as a strong algorithm proof', () => {
    const ast = parse(`${IMPORTS} enum Mode { STRONG, LEGACY }
      class F { void f(HttpServletRequest request) throws Exception {
        String raw = request.getParameter("algorithm"); Mode.valueOf(raw); Cipher.getInstance(raw);
      } }`)
    assert.deepStrictEqual(cwes(reported(ast)), ['CWE-327'])
  })
  it('does not propagate a guard into a nested callback', () => {
    const ast = parse(`${IMPORTS} class F { void f(HttpServletRequest request) throws Exception {
      String raw = request.getParameter("algorithm"); if (!"SHA-256".equals(raw)) return;
      Runnable task = new Runnable() { public void run() { MessageDigest.getInstance("MD5"); } };
    } }`)
    assert.deepStrictEqual(cwes(reported(ast)), ['CWE-328'])
  })
  it('isolates same-line functions, imports, and results by AST identity', () => {
    const ast = parse(
      `${IMPORTS} class F { void f() { Cipher.getInstance("DES"); } void g() { Cipher.getInstance("AES/GCM/NoPadding"); } }`
    )
    assert.deepStrictEqual(
      reported(ast).map((item) => cryptoName(item.functionNode?.id)),
      ['f']
    )
    assert.strictEqual(reported(parse('class F { void f() { Cipher.getInstance("DES"); } }')).length, 0)
    const analysis = new JavaCryptoTlsGuardAnalysis().analyze(ast)
    analysis.analyze(parse('class F { void f() { Cipher.getInstance("DES"); } }'))
    assert.strictEqual(analysis.decisions.size, 0)
  })
  it('requires the real taint engine for unannotated helper parameters in the CLI fixture', () => {
    assert.strictEqual(reported(parse(engineFixture())).length, 0)
  })
  it('preserves cloned constructor entrypoints by FunctionDefinition identity without changing other cache entries', () => {
    const Checker = require('../../src/checker/taint/java/java-crypto-tls-guard-checker')
    const DefaultChecker = require('../../src/checker/taint/java/java-default-taint-checker')
    const ast = parse(`${IMPORTS} class F { void f() { new IvParameterSpec(new byte[16]); } void g() {} }`)
    const functions: CryptoNode[] = []
    walkCryptoAst(ast, (node) => {
      if (node.type === 'FunctionDefinition') functions.push(node)
    })
    const originalPrepare = DefaultChecker.prototype.prepareEntryPoints
    const checker = new Checker({})
    const cache = new Map<any, boolean>()
    const original = { ast: { node: functions[0] } }
    const unrelated = { ast: { node: functions[1] } }
    cache.set(unrelated, false)
    DefaultChecker.prototype.prepareEntryPoints = function () {
      this.entryPoints.push({ entryPointSymVal: original })
    }
    try {
      checker.prepareEntryPoints(
        { fileManager: { f: { astNode: ast } }, pruneInfoMap: { matchSinkCacheMap: cache } },
        {}
      )
      const clone = { ast: { node: functions[0] } }
      cache.set(clone, false)
      assert.strictEqual(cache.has(clone), true)
      assert.strictEqual(cache.get(clone), true)
      assert.strictEqual(cache.get(unrelated), false)
      assert.strictEqual(cache.has({ ast: { node: functions[1] } }), false)
    } finally {
      DefaultChecker.prototype.prepareEntryPoints = originalPrepare
    }
  })
})

describe('Java crypto/TLS: JavaAnalyzer + SpringAnalyzer CLI SARIF 2.1.0 parity', function () {
  this.timeout(240000)
  const reports = new Map<string, any>()
  const ranges = new Map<string, { start: number; end: number }>()
  before(() => {
    fs.mkdirSync(ARTIFACTS, { recursive: true })
    const source = path.join(ARTIFACTS, 'fixture')
    fs.mkdirSync(source, { recursive: true })
    let content = `${IMPORTS}\n@RestController\nclass CryptoFixture {\n`
    for (const item of CASES) {
      const start = content.split('\n').length
      content += `${method(item)}\n`
      ranges.set(item.name, { start, end: content.split('\n').length - 1 })
    }
    content += '}\n'
    fs.writeFileSync(path.join(source, 'CryptoFixture.java'), content)
    fs.writeFileSync(path.join(source, 'EngineFixture.java'), engineFixture())
    // Enum declarations are intentionally limited to parser unit tests above.
    for (const analyzer of ['JavaAnalyzer', 'SpringAnalyzer'])
      for (const mode of ['fallback', 'configured']) {
        const key = `${analyzer}-${mode}`
        const report = path.join(ARTIFACTS, key)
        const args = [
          '--require',
          'tsx/cjs',
          'src/main.ts',
          source,
          '--analyzer',
          analyzer,
          '--checkerIds',
          JAVA_CRYPTO_TLS_CHECKER_ID,
          '--report',
          report,
          '--workerCount',
          '1',
        ]
        if (mode === 'configured') args.push('--ruleConfigFile', RULE_FILE)
        const result = spawnSync(process.execPath, args, {
          cwd: ROOT,
          encoding: 'utf8',
          timeout: 150000,
          maxBuffer: 20 * 1024 * 1024,
        })
        fs.writeFileSync(path.join(ARTIFACTS, `${key}.log`), `${result.stdout || ''}\n${result.stderr || ''}`)
        assert.ifError(result.error)
        assert.strictEqual(result.status, 0, `${key}: see logs/pr52-validation-artifacts/${key}.log`)
        const file = path.join(report, 'report.sarif')
        assert.ok(fs.existsSync(file), `${key}: missing SARIF`)
        reports.set(key, JSON.parse(fs.readFileSync(file, 'utf8')))
      }
  })
  for (const analyzer of ['JavaAnalyzer', 'SpringAnalyzer']) {
    for (const mode of ['fallback', 'configured']) {
      const key = `${analyzer}-${mode}`
      it(`${key}: SARIF 2.1.0, all requested CWEs, source/sink evidence and locations`, () => {
        const report = reports.get(key)
        assert.strictEqual(report.version, '2.1.0')
        const results = report.runs.flatMap((run: any) => run.results || [])
        const tags = new Set(results.flatMap((result: any) => result.sinkInfo?.sinkAttribute || []))
        for (const cwe of ['CWE-295', 'CWE-327', 'CWE-328', 'CWE-329', 'CWE-330']) assert.ok(tags.has(cwe), cwe)
        for (const result of results) {
          assert.ok(result.locations?.[0]?.physicalLocation?.region?.startLine > 0)
          const trace = result.codeFlows.flatMap((flow: any) => flow.threadFlows).flatMap((flow: any) => flow.locations)
          assert.ok(trace.length >= 2)
          assert.ok(JSON.stringify(trace).includes('SOURCE'))
          assert.ok(JSON.stringify(trace).includes('SINK'))
        }
      })
      for (const item of CASES)
        it(`${key}: ${item.name}`, () => {
          const range = ranges.get(item.name)!
          const results = reports
            .get(key)
            .runs.flatMap((run: any) => run.results || [])
            .filter((result: any) => {
              if (!result.locations[0].physicalLocation.artifactLocation.uri.endsWith('CryptoFixture.java'))
                return false
              const line = result.locations[0].physicalLocation.region.startLine
              return line >= range.start && line <= range.end
            })
          const attributes = [...new Set(results.flatMap((result: any) => result.sinkInfo.sinkAttribute))].sort()
          assert.deepStrictEqual(attributes, [...item.cwes].sort(), `${key}/${item.name}`)
        })
      for (const item of ENGINE_METHODS)
        it(`${key}: interprocedural taint / ${item.name}`, () => {
          const source = engineFixture().split('\n')
          const line = source.findIndex((text) => text.includes(`void ${item.name}(`)) + 1
          const results = reports
            .get(key)
            .runs.flatMap((run: any) => run.results || [])
            .filter(
              (result: any) =>
                result.locations[0].physicalLocation.artifactLocation.uri.endsWith('EngineFixture.java') &&
                result.locations[0].physicalLocation.region.startLine === line
            )
          assert.deepStrictEqual(
            [...new Set(results.flatMap((result: any) => result.sinkInfo.sinkAttribute))].sort(),
            item.cwes
          )
          for (const result of results) {
            assert.ok(JSON.stringify(result.codeFlows).includes('getParameter'), 'preserve the actual external source')
            assert.ok(JSON.stringify(result.codeFlows).includes('ARG PASS'), 'preserve helper argument propagation')
          }
        })
    }
    it(`${analyzer}: exact fallback / ruleConfigFile whole-document SARIF parity`, () => {
      assert.deepStrictEqual(reports.get(`${analyzer}-fallback`), reports.get(`${analyzer}-configured`))
    })
  }
  it('registers immediately after antql_getsubclass and remains outside all default packs', () => {
    const config = JSON.parse(fs.readFileSync(path.join(ROOT, 'resource/checker/checker-config.json'), 'utf8'))
    const index = config.findIndex((item: any) => item.checkerId === JAVA_CRYPTO_TLS_CHECKER_ID)
    assert.ok(index > 0)
    assert.strictEqual(config[index - 1].checkerId, 'antql_getsubclass')
    assert.ok(
      !fs
        .readFileSync(path.join(ROOT, 'resource/checker/checker-pack-config.json'), 'utf8')
        .includes(JAVA_CRYPTO_TLS_CHECKER_ID)
    )
  })
})
