import { describe, it, before } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import {
  DEFAULT_GO_CRYPTO_DESER_POLICY,
  GO_CRYPTO_DESER_CHECKER_ID,
  getGoCryptoDeserPolicy,
  scanGoCryptoDeser,
  type GoNode,
  type GoCryptoDeserPolicy,
} from '../../src/checker/taint/go/go-crypto-deser-guards'

const ROOT = path.resolve(__dirname, '../..')
const ARTIFACTS = path.join(ROOT, 'logs/pr57-validation-artifacts')
const EXAMPLE = path.join(ROOT, 'resource/example-rule-config/rule_config_go_crypto_deser_guard.json')
const { resolveUastBinaryPath } = require('../../src/util/file-util')
const Parser = require('../../src/engine/parser/golang/go-ast-builder')
const sdk = process.env.YASA_GO_CRYPTO_DESER_UAST_SDK
const binary = resolveUastBinaryPath({
  uastSDKPath: sdk,
  binaryName: 'uast4go',
  devPath: path.join(ROOT, 'deps/uast4go/uast4go'),
})
const cache = new Map<string, { unit: GoNode; file: string }>()
let fixtureNumber = 0

function findUnit(value: unknown): GoNode | undefined {
  if (!value || typeof value !== 'object') return undefined
  if ((value as GoNode).type === 'CompileUnit') return value as GoNode
  for (const item of Object.values(value)) {
    const result = findUnit(item)
    if (result) return result
  }
  return undefined
}

function parse(code: string): { unit: GoNode; file: string } {
  const existing = cache.get(code)
  if (existing) return existing
  const folder = path.join(ARTIFACTS, 'fixture-' + ++fixtureNumber)
  fs.mkdirSync(folder, { recursive: true })
  const file = path.join(folder, 'main.go')
  fs.writeFileSync(file, code)
  const parsed = Parser.parseSingleFile(file.replace(/\\/g, '/'), {
    language: 'golang',
    uastSDKPath: binary,
    ASTFileOutput: path.join(folder, 'uast.json'),
    dumpAST: true,
  })
  const unit = findUnit(parsed)
  assert.ok(unit, 'real uast4go must produce a CompileUnit')
  const result = { unit: unit!, file }
  cache.set(code, result)
  return result
}

function fixture(imports: string, body: string): string {
  return 'package main\nimport (\n' + imports + '\n)\n' + body + '\nfunc main() {}\n'
}

function expectMarkers(code: string, policy?: GoCryptoDeserPolicy): void {
  const expected = code
    .split('\n')
    .flatMap((line, index) => [...line.matchAll(/want (CWE-\d+)/g)].map((match) => [index + 1, match[1]]))
  const found = scanGoCryptoDeser(parse(code).unit, policy)
  assert.deepStrictEqual(
    found.map((d) => [d.node.loc!.start.line, d.cwe]),
    expected,
    JSON.stringify(found.map((d) => ({ line: d.node.loc?.start.line, rule: d.rule })))
  )
}

const MIXED = fixture(
  `
 "crypto/des"
 "crypto/rc4"
 "crypto/md5"
 "crypto/sha1"
 "crypto/tls"
 "encoding/gob"
 "math/rand"
 "net/http"
 "io"
 "bytes"
`,
  `
type Payload struct { Name string }
func vulnerable(req *http.Request) {
 des.NewCipher(nil) // want CWE-327
 des.NewTripleDESCipher(nil) // want CWE-327
 rc4.NewCipher(nil) // want CWE-327
 md5.New() // want CWE-328
 md5.Sum(nil) // want CWE-328
 sha1.New() // want CWE-328
 sha1.Sum(nil) // want CWE-328
 _ = tls.Config{MinVersion: tls.VersionSSL30} // want CWE-327
 _ = tls.Config{MinVersion: tls.VersionTLS10} // want CWE-327
 _ = tls.Config{MinVersion: tls.VersionTLS11} // want CWE-327
 token := rand.Int() // want CWE-330
 secret := rand.Intn(100) // want CWE-330
 key := rand.Int63() // want CWE-330
 nonce := make([]byte, 16)
 rand.Read(nonce) // want CWE-330
 tokenRng := rand.New(rand.NewSource(1)) // want CWE-330
 _, _, _, _, _ = token, secret, key, nonce, tokenRng
 var dst Payload
 gob.NewDecoder(req.Body).Decode(&dst) // want CWE-502
 decoder := gob.NewDecoder(req.Body)
 decoder.Decode(&dst) // want CWE-502
 raw, _ := io.ReadAll(req.Body)
 gob.NewDecoder(bytes.NewReader(raw)).Decode(&dst) // want CWE-502
}
`
)

describe('Go crypto/deserialization policy', () => {
  it('keeps the entire example policy identical to a fresh built-in fallback', () => {
    const external = JSON.parse(fs.readFileSync(EXAMPLE, 'utf8'))
    assert.deepStrictEqual(external, [
      { checkerIds: [GO_CRYPTO_DESER_CHECKER_ID], goCryptoDeserGuard: DEFAULT_GO_CRYPTO_DESER_POLICY },
    ])
    assert.deepStrictEqual(getGoCryptoDeserPolicy(), external[0].goCryptoDeserGuard)
    const copy = getGoCryptoDeserPolicy()
    copy.weakHashes.length = 0
    assert.strictEqual(getGoCryptoDeserPolicy().weakHashes.length, 4)
  })

  it('rejects malformed policies and undocumented non-security boundaries', () => {
    for (const policy of [
      null,
      {},
      { ...getGoCryptoDeserPolicy(), maxDecodeBytes: -1 },
      {
        ...getGoCryptoDeserPolicy(),
        nonSecurityFunctions: [{ name: 'generateToken', reason: '' }],
      },
    ])
      assert.throws(() => getGoCryptoDeserPolicy(policy), /Invalid goCryptoDeserGuard/)
  })

  it('registers immediately after urfave and remains absent from all checker packs', () => {
    const registry = JSON.parse(fs.readFileSync(path.join(ROOT, 'resource/checker/checker-config.json'), 'utf8'))
    const index = registry.findIndex((r: { checkerId: string }) => r.checkerId === GO_CRYPTO_DESER_CHECKER_ID)
    assert.ok(index > 0)
    assert.strictEqual(registry[index - 1].checkerId, 'urfave-cli-builtIn')
    const packs = fs.readFileSync(path.join(ROOT, 'resource/checker/checker-pack-config.json'), 'utf8')
    assert.ok(!packs.includes(GO_CRYPTO_DESER_CHECKER_ID))
  })
})

describe('Go crypto/deserialization with real uast4go', function () {
  this.timeout(180000)
  before(function () {
    if (sdk) assert.ok(binary, 'YASA_GO_CRYPTO_DESER_UAST_SDK points to an unavailable parser')
    if (!binary) this.skip()
    fs.mkdirSync(ARTIFACTS, { recursive: true })
  })

  it('reports all requested weak APIs, legacy versions, security PRNGs and gob flows', () => expectMarkers(MIXED))

  it('suppresses modern hashes, AES/GCM, modern TLS, crypto/rand and JSON', () => {
    expectMarkers(
      fixture(
        `
 "crypto/sha256"
 "crypto/sha512"
 "crypto/aes"
 "crypto/cipher"
 "crypto/tls"
 rand "crypto/rand"
 "encoding/json"
 "math/big"
 "net/http"
`,
        `
func safe(req *http.Request) {
 sha256.New(); sha256.Sum256(nil); sha512.New(); sha512.Sum512(nil)
 block, _ := aes.NewCipher(make([]byte, 32)); cipher.NewGCM(block)
 _ = tls.Config{MinVersion: tls.VersionTLS12}
 _ = tls.Config{MinVersion: tls.VersionTLS13}
 token := make([]byte, 32); rand.Read(token)
 secret, _ := rand.Int(rand.Reader, big.NewInt(100)); _ = secret
 var value interface{}
 json.NewDecoder(req.Body).Decode(&value)
}
`
      )
    )
  })

  it('resolves import aliases, function aliases and dot imports', () => {
    expectMarkers(
      fixture(
        `
 legacy "crypto/md5"
 . "crypto/sha1"
 weak "math/rand"
`,
        `
func aliases() {
 digest := legacy.Sum
 digest(nil) // want CWE-328
 New() // want CWE-328
 token := weak.Intn(100) // want CWE-330
 _ = token
}
`
      )
    )
  })

  it('ignores unrelated packages and lexical or parameter shadowing', () => {
    expectMarkers(
      fixture(
        `
 "crypto/md5"
 rand "math/rand"
 other "example/crypto/md5"
`,
        `
type local struct {}
func (local) Sum(v []byte) {}
func (local) Int() int { return 1 }
func shadow(md5 local) { md5.Sum(nil) }
func values() {
 md5 := local{}; md5.Sum(nil)
 rand := local{}; token := rand.Int(); _ = token
 other.Sum(nil)
}
`
      )
    )
  })

  it('does not let struct field names shadow file imports', () => {
    expectMarkers(
      fixture(
        `"crypto/md5"\n"math/rand"`,
        `
type Fields struct { md5 int; rand int }
func fields() {
 md5.New() // want CWE-328
 token := rand.Int() // want CWE-330
 _ = token
}
`
      )
    )
  })

  it('does not suppress weak operations because modern crypto is nearby', () => {
    expectMarkers(
      fixture(
        `
 "crypto/md5"
 "crypto/sha256"
 "crypto/tls"
`,
        `
func nearby() {
 sha256.New()
 md5.New() // want CWE-328
 cfg := &tls.Config{MinVersion: tls.VersionTLS13}
 cfg.MinVersion = tls.VersionTLS10 // want CWE-327
 cfg.MinVersion = tls.VersionTLS12
}
`
      )
    )
  })

  it('follows weak random aliases and local generators into sensitive uses', () => {
    expectMarkers(
      fixture(
        `"math/rand"`,
        `
func aliases() {
 value := rand.Int63() // want CWE-330
 token := value
 generator := rand.New(rand.NewSource(1)) // want CWE-330
 secret := generator.Intn(100) // want CWE-330
 next := rand.Int
 key := next() // want CWE-330
 keys := rand.Int63() // want CWE-330
 _, _, _, _ = token, secret, key, keys
}
func generateToken() int {
 return rand.Int() // want CWE-330
}
`
      )
    )
  })

  it('ignores non-security random uses and words that merely contain key', () => {
    expectMarkers(
      fixture(
        `"math/rand"`,
        `
func simulate() {
 jitter := rand.Intn(100)
 monkey := rand.Int()
 sample := rand.Int63()
 buf := make([]byte, 8); rand.Read(buf)
 rng := rand.New(rand.NewSource(1))
 _, _, _, _ = jitter, monkey, sample, rng.Int()
}
`
      )
    )
  })

  it('honors an explicit non-security policy boundary without hiding weak hashes', () => {
    const policy = getGoCryptoDeserPolicy()
    policy.nonSecurityFunctions = [
      { name: 'simulateToken', reason: 'Public deterministic board-game counters; never credentials.' },
    ]
    expectMarkers(
      fixture(
        `"math/rand"\n"crypto/md5"`,
        `
func simulateToken() {
 token := rand.Int(); _ = token
 md5.New() // want CWE-328
}
func realToken() int { return rand.Int() } // want CWE-330
`
      ),
      policy
    )
  })

  it('accepts bounded readers only with concrete destinations and a positive policy-sized limit', () => {
    expectMarkers(
      fixture(
        `
 "encoding/gob"
 "net/http"
 "io"
`,
        `
type Payload struct { Name string }
func bounds(req *http.Request, w http.ResponseWriter) {
 var dst Payload
 gob.NewDecoder(io.LimitReader(req.Body, 1024)).Decode(&dst)
 const capBytes = 64 * 1024
 reader := http.MaxBytesReader(w, req.Body, capBytes)
 gob.NewDecoder(reader).Decode(&dst)
 req.Body = http.MaxBytesReader(w, req.Body, 2048)
 gob.NewDecoder(req.Body).Decode(&dst)
}
func unconfined(req *http.Request, dynamicLimit int) {
 var anyValue interface{}
 var dst Payload
 gob.NewDecoder(io.LimitReader(req.Body, 1024)).Decode(&anyValue) // want CWE-502
 gob.NewDecoder(io.LimitReader(req.Body, -1)).Decode(&dst) // want CWE-502
 gob.NewDecoder(io.LimitReader(req.Body, 0)).Decode(&dst) // want CWE-502
 gob.NewDecoder(io.LimitReader(req.Body, dynamicLimit)).Decode(&dst) // want CWE-502
 gob.NewDecoder(io.LimitReader(req.Body, 1 << 30)).Decode(&dst) // want CWE-502
}
`
      )
    )
  })

  it('does not confuse bounds on another reader or one branch with a guard on this input', () => {
    expectMarkers(
      fixture(
        `"encoding/gob"\n"net/http"\n"io"`,
        `
type Payload struct { Name string }
func branching(req *http.Request, flip bool) {
 var dst Payload
 _ = io.LimitReader(req.Body, 1024)
 gob.NewDecoder(req.Body).Decode(&dst) // want CWE-502
 reader := req.Body
 if flip { reader = io.LimitReader(reader, 1024) }
 gob.NewDecoder(reader).Decode(&dst) // want CWE-502
 if flip { reader := io.LimitReader(req.Body, 1024); _ = reader }
 gob.NewDecoder(reader).Decode(&dst) // want CWE-502
 if flip { reader = io.LimitReader(reader, 1024) } else { reader = io.LimitReader(reader, 2048) }
 gob.NewDecoder(reader).Decode(&dst)
}
`
      )
    )
  })

  it('tracks network connections and their Read buffers but ignores local constant readers', () => {
    expectMarkers(
      fixture(
        `"net"\n"encoding/gob"\n"bytes"`,
        `
type Payload struct { Name string }
func network(conn net.Conn) {
 var dst Payload
 gob.NewDecoder(conn).Decode(&dst) // want CWE-502
 data := make([]byte, 1024); conn.Read(data)
 gob.NewDecoder(bytes.NewReader(data)).Decode(&dst) // want CWE-502
 gob.NewDecoder(bytes.NewReader([]byte("local fixture"))).Decode(&dst)
}
`
      )
    )
  })

  it('recognizes a checked, fail-closed authentication guard on exactly the decoded payload', () => {
    expectMarkers(
      fixture(
        `"crypto/ed25519"\n"encoding/gob"\n"net/http"\n"io"\n"bytes"`,
        `
type Payload struct { Name string }
func checked(req *http.Request, pub ed25519.PublicKey, sig []byte) {
 data, _ := io.ReadAll(req.Body)
 if !ed25519.Verify(pub, data, sig) { return }
 var dst Payload
 gob.NewDecoder(bytes.NewReader(data)).Decode(&dst)
}
func positive(req *http.Request, pub ed25519.PublicKey, sig []byte) {
 data, _ := io.ReadAll(req.Body)
 var dst Payload
 ok := ed25519.Verify(pub, data, sig)
 if ok { gob.NewDecoder(bytes.NewReader(data)).Decode(&dst) }
 gob.NewDecoder(bytes.NewReader(data)).Decode(&dst) // want CWE-502
}
func ignored(req *http.Request, pub ed25519.PublicKey, sig []byte) {
 data, _ := io.ReadAll(req.Body)
 ed25519.Verify(pub, data, sig)
 var dst Payload
 gob.NewDecoder(bytes.NewReader(data)).Decode(&dst) // want CWE-502
}
func wrong(req *http.Request, other *http.Request, pub ed25519.PublicKey, sig []byte) {
 data, _ := io.ReadAll(req.Body)
 unrelated, _ := io.ReadAll(other.Body)
 if !ed25519.Verify(pub, unrelated, sig) { return }
 var dst Payload
 gob.NewDecoder(bytes.NewReader(data)).Decode(&dst) // want CWE-502
}
`
      )
    )
  })

  it('keeps nonterminating, late and short-circuit authentication from becoming unconditional', () => {
    expectMarkers(
      fixture(
        `"crypto/ed25519"\n"encoding/gob"\n"net/http"\n"io"\n"bytes"`,
        `
type Payload struct { Name string }
func ordering(req *http.Request, pub ed25519.PublicKey, sig []byte, flip bool) {
 data, _ := io.ReadAll(req.Body)
 var dst Payload
 gob.NewDecoder(bytes.NewReader(data)).Decode(&dst) // want CWE-502
 if !ed25519.Verify(pub, data, sig) { println("failed") }
 gob.NewDecoder(bytes.NewReader(data)).Decode(&dst) // want CWE-502
 if flip || ed25519.Verify(pub, data, sig) {
  gob.NewDecoder(bytes.NewReader(data)).Decode(&dst) // want CWE-502
 }
 if ed25519.Verify(pub, data, sig) && flip {
  gob.NewDecoder(bytes.NewReader(data)).Decode(&dst)
 }
}
`
      )
    )
  })

  it('requires explicit policy for application authentication helpers', () => {
    const code = fixture(
      `"example/policy"\n"encoding/gob"\n"net/http"\n"io"\n"bytes"`,
      `
type Payload struct { Name string }
func application(req *http.Request) {
 data, _ := io.ReadAll(req.Body)
 if !policy.VerifyPayload(data) { return }
 var dst Payload
 gob.NewDecoder(bytes.NewReader(data)).Decode(&dst) // want CWE-502
}
`
    )
    expectMarkers(code)
    const custom = getGoCryptoDeserPolicy()
    custom.authenticationGuards.push({ function: 'example/policy.VerifyPayload', payloadArgument: 0 })
    assert.deepStrictEqual(scanGoCryptoDeser(parse(code).unit, custom), [])
  })

  it('does not authenticate a second read or a differently transformed payload from the same request', () => {
    expectMarkers(
      fixture(
        `"crypto/ed25519"\n"encoding/gob"\n"net/http"\n"io"\n"bytes"`,
        `
type Payload struct { Name string }
func separate(req *http.Request, pub ed25519.PublicKey, sig []byte) {
 first, _ := io.ReadAll(req.Body)
 second, _ := io.ReadAll(req.Body)
 if !ed25519.Verify(pub, first, sig) { return }
 var dst Payload
 gob.NewDecoder(bytes.NewReader(second)).Decode(&dst) // want CWE-502
 gob.NewDecoder(bytes.NewReader(first)).Decode(&dst)
}
func transformation(req *http.Request, pub ed25519.PublicKey, sig []byte) {
 data, _ := io.ReadAll(req.Body)
 changed := change(data)
 if !ed25519.Verify(pub, changed, sig) { return }
 var dst Payload
 gob.NewDecoder(bytes.NewReader(data)).Decode(&dst) // want CWE-502
}
func change(data []byte) []byte { return data }
`
      )
    )
  })

  it('keeps interface destinations unconfined after initialization and reassignment', () => {
    expectMarkers(
      fixture(
        `"encoding/gob"\n"net/http"\n"io"`,
        `
type Envelope interface{}
func interfaces(req *http.Request) {
 var dynamic interface{} = "initial"
 var named Envelope
 named = "changed"
 gob.NewDecoder(io.LimitReader(req.Body, 1024)).Decode(&dynamic) // want CWE-502
 gob.NewDecoder(io.LimitReader(req.Body, 1024)).Decode(&named) // want CWE-502
}
`
      )
    )
  })

  it('does not cap findings at ten', () => {
    const code = fixture(
      `"crypto/md5"`,
      'func many() {\n' + Array.from({ length: 25 }, () => 'md5.New() // want CWE-328').join('\n') + '\n}'
    )
    expectMarkers(code)
    assert.strictEqual(scanGoCryptoDeser(parse(code).unit).length, 25)
  })

  it('emits stable findings once per CompileUnit through the checker startup hook', () => {
    const Checker = require('../../src/checker/taint/go/go-crypto-deser-guard-checker')
    const ResultManager = require('../../src/engine/analyzer/common/result-manager')
    const manager = new ResultManager()
    const checker = new Checker(manager)
    const { unit, file } = parse(MIXED)
    const analyzer = { fileManager: { [file]: { astNode: unit }, 'ignored.txt': { astNode: unit } } }
    checker.triggerAtStartOfAnalyze(analyzer)
    checker.triggerAtStartOfAnalyze(analyzer)
    const found = manager.getFindings().taintflow
    assert.strictEqual(found.length, 18)
    assert.ok(
      found.every((f: { sinkInfo: { checkerId: string } }) => f.sinkInfo.checkerId === GO_CRYPTO_DESER_CHECKER_ID)
    )
  })

  it('produces exactly equal SARIF 2.1.0 from fallback and --ruleConfigFile through the Go CLI', () => {
    const input = parse(MIXED)
    function cli(name: string, ruleConfig?: string): Record<string, any> {
      const folder = path.join(ARTIFACTS, name)
      const args = [
        '--require',
        'tsx/cjs',
        path.join(ROOT, 'src/main.ts'),
        '--sourcePath',
        input.file,
        '--language',
        'golang',
        '--single',
        '--checkerIds',
        GO_CRYPTO_DESER_CHECKER_ID,
        '--uastSDKPath',
        binary!,
        '--report',
        folder,
      ]
      if (ruleConfig) args.push('--ruleConfigFile', ruleConfig)
      const result = spawnSync(process.execPath, args, {
        cwd: ROOT,
        encoding: 'utf8',
        timeout: 120000,
        maxBuffer: 16 * 1024 * 1024,
      })
      fs.writeFileSync(path.join(ARTIFACTS, name + '.stdout.log'), result.stdout || '')
      fs.writeFileSync(path.join(ARTIFACTS, name + '.stderr.log'), result.stderr || '')
      assert.ifError(result.error)
      assert.strictEqual(result.status, 0, result.stderr + result.stdout)
      return JSON.parse(fs.readFileSync(path.join(folder, 'report.sarif'), 'utf8'))
    }
    const fallback = cli('cli-fallback')
    const configured = cli('cli-configured', EXAMPLE)
    assert.strictEqual(fallback.version, '2.1.0')
    assert.strictEqual(fallback.runs[0].results.length, 18)
    assert.deepStrictEqual(configured, fallback)
    const cwes = new Set(fallback.runs[0].results.map((r: { sinkInfo: { cwe: string } }) => r.sinkInfo.cwe))
    assert.deepStrictEqual([...cwes].sort(), ['CWE-327', 'CWE-328', 'CWE-330', 'CWE-502'])
    for (const result of fallback.runs[0].results) {
      assert.ok(result.locations[0].physicalLocation.region.startLine > 0)
      assert.ok(result.codeFlows.length > 0)
    }
    const custom = getGoCryptoDeserPolicy()
    custom.weakHashes = []
    const customFile = path.join(ARTIFACTS, 'custom-policy.json')
    fs.writeFileSync(
      customFile,
      JSON.stringify([{ checkerIds: [GO_CRYPTO_DESER_CHECKER_ID], goCryptoDeserGuard: custom }])
    )
    assert.strictEqual(cli('cli-custom-policy', customFile).runs[0].results.length, 14)
    fs.writeFileSync(
      path.join(ARTIFACTS, 'sarif-parity.json'),
      JSON.stringify(
        { exactWholeDocumentParity: true, results: 18, customPolicyResults: 14, cwes: [...cwes].sort() },
        null,
        2
      )
    )
  })
})
