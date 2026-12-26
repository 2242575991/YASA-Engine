import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { before, after, describe, it } from 'mocha'
import {
  analyzeJwtCrypto,
  CHECKER_ID,
  DEFAULT_GUARD_RULES,
  jwtOptionsAreSafe,
  type GuardKind,
} from '../../src/checker/taint/js/js-jwt-crypto-guards'

const root = path.resolve(__dirname, '../..')
const safeHS = "{ algorithms: ['HS256'] }"
const safeRS = "{ algorithms: ['RS256'] }"
const verify = `jwt.verify(token, key, ${safeHS});`
type Case = [string, string, GuardKind[]]

function inspect(body: string): GuardKind[] {
  return analyzeJwtCrypto(
    `function handle(token, otherToken, password, candidateSecret, storedSecret, req, flag, key) { ${body} }`
  ).map((issue) => issue.rule.kind)
}

describe('JWT and crypto verification guards', () => {
  const safeOptions = [
    ['HS256'],
    ['HS384'],
    ['HS512'],
    ['HS256', 'HS512'],
    ['RS256'],
    ['RS384'],
    ['RS512'],
    ['RS256', 'RS512'],
    ['PS256'],
    ['PS384'],
    ['PS512'],
    ['ES256'],
    ['ES384'],
    ['ES512'],
    ['EdDSA'],
  ]
  for (const algorithms of safeOptions) {
    it(`accepts explicit ${algorithms.join('/')} allowlists`, () => {
      assert.strictEqual(jwtOptionsAreSafe({ algorithms }), true)
      assert.deepStrictEqual(
        inspect(`jwt.verify(token, key, ${JSON.stringify({ algorithms })}); jwt.decode(token);`),
        []
      )
    })
  }

  const badOptions: Array<[string, unknown]> = [
    ['missing options', undefined],
    ['null options', null],
    ['empty options', {}],
    ['empty algorithms', { algorithms: [] }],
    ['string algorithms', { algorithms: 'HS256' }],
    ['none only', { algorithms: ['none'] }],
    ['none with HS256', { algorithms: ['HS256', 'none'] }],
    ['HMAC and RSA', { algorithms: ['HS256', 'RS256'] }],
    ['RSA and EC', { algorithms: ['RS256', 'ES256'] }],
    ['RSA and PSS', { algorithms: ['RS256', 'PS256'] }],
    ['unknown algorithm', { algorithms: ['HS128'] }],
    ['lowercase algorithm', { algorithms: ['hs256'] }],
    ['non-string algorithm', { algorithms: ['HS256', 256] }],
    ['expiration ignored', { algorithms: ['HS256'], ignoreExpiration: true }],
    ['truthy expiration option', { algorithms: ['HS256'], ignoreExpiration: 'true' }],
  ]
  for (const [name, options] of badOptions) {
    it(`rejects ${name} as a verification guard`, () => {
      assert.strictEqual(jwtOptionsAreSafe(options), false)
      const thirdArgument = options === undefined ? '' : `, ${JSON.stringify(options)}`
      assert.deepStrictEqual(inspect(`jwt.verify(token, key${thirdArgument}); jwt.decode(token);`), [
        'jwt-verify',
        'jwt-decode',
      ])
    })
  }

  const cases: Case[] = [
    ['unverified jwt.decode', 'return jwt.decode(token);', ['jwt-decode']],
    ['unverified jsonwebtoken.decode', 'return jsonwebtoken.decode(token);', ['jwt-decode']],
    ['unverified jose.decodeJwt', 'return jose.decodeJwt(token);', ['jwt-decode']],
    ['standalone jose decodeJwt', 'return decodeJwt(token);', ['jwt-decode']],
    ['strong RSA verification', `jwt.verify(token, key, ${safeRS}); return jwt.decode(token);`, []],
    [
      'explicit expiration checking',
      `jwt.verify(token, key, { algorithms: ['HS256'], ignoreExpiration: false }); jwt.decode(token);`,
      [],
    ],
    ['verification after decode', `jwt.decode(token); ${verify}`, ['jwt-decode']],
    ['verification of different token', `jwt.verify(otherToken, key, ${safeHS}); jwt.decode(token);`, ['jwt-decode']],
    ['verification under optional branch', `if(flag) { ${verify} } jwt.decode(token);`, ['jwt-decode']],
    ['verification in both branches', `if(flag) { ${verify} } else { ${verify} } jwt.decode(token);`, []],
    ['early exit from unverified branch', `if(flag) { ${verify} } else { return; } jwt.decode(token);`, []],
    ['unreachable verification', `if(false) { ${verify} } jwt.decode(token);`, ['jwt-decode']],
    ['unconditional true branch', `if(true) { ${verify} } jwt.decode(token);`, []],
    ['verification swallowed by catch', `try { ${verify} } catch(e) {} jwt.decode(token);`, ['jwt-decode']],
    ['catch exits after failed verification', `try { ${verify} } catch(e) { throw e; } jwt.decode(token);`, []],
    ['decode inside catch', `try { ${verify} } catch(e) { jwt.decode(token); }`, ['jwt-decode']],
    ['finally verification', `try { work(); } finally { ${verify} } jwt.decode(token);`, []],
    [
      'callback verification does not dominate',
      `jwt.verify(token, key, ${safeHS}, (err, claims) => {}); jwt.decode(token);`,
      ['jwt-decode'],
    ],
    [
      'callback identifier does not dominate',
      `jwt.verify(token, key, ${safeHS}, callback); jwt.decode(token);`,
      ['jwt-decode'],
    ],
    [
      'optional verification does not dominate',
      `jwt.verify?.(token, key, ${safeHS}); jwt.decode(token);`,
      ['jwt-decode'],
    ],
    [
      'short-circuit verification does not dominate',
      `flag && jwt.verify(token, key, ${safeHS}); jwt.decode(token);`,
      ['jwt-decode'],
    ],
    [
      'ternary verification does not dominate',
      `flag ? jwt.verify(token, key, ${safeHS}) : null; jwt.decode(token);`,
      ['jwt-decode'],
    ],
    ['loop body verification does not dominate', `while(flag) { ${verify} } jwt.decode(token);`, ['jwt-decode']],
    [
      'do-while test cannot guard earlier body',
      `do { jwt.decode(token); } while(jwt.verify(token, key, ${safeHS}));`,
      ['jwt-decode'],
    ],
    ['reassigned token invalidates guard', `${verify} token = otherToken; jwt.decode(token);`, ['jwt-decode']],
    ['overwritten input loses taint', 'token = "public"; jwt.decode(token);', []],
    ['constant decode is not an input sink', 'jwt.decode("public fixture");', []],
    [
      'token alias shares verification',
      `const alias = token; jwt.verify(alias, key, ${safeHS}); jwt.decode(token);`,
      [],
    ],
    [
      'reassigning alias leaves original verified',
      `let alias = token; ${verify} alias = otherToken; jwt.decode(token);`,
      [],
    ],
    [
      'alias points to new unverified input',
      `let alias = token; ${verify} alias = otherToken; jwt.decode(alias);`,
      ['jwt-decode'],
    ],
    ['member token identity', `jwt.verify(req.body.token, key, ${safeHS}); jwt.decode(req.body.token);`, []],
    [
      'member token mutation',
      `jwt.verify(req.body.token, key, ${safeHS}); req.body.token = otherToken; jwt.decode(req.body.token);`,
      ['jwt-decode'],
    ],
    ['same-named token in another function', `${verify} function later(token) { jwt.decode(token); }`, ['jwt-decode']],
    ['deferred closure is not verified', `${verify} const later = () => jwt.decode(token);`, ['jwt-decode']],
    [
      'nested lexical shadowing',
      `${verify} { const token = otherToken; jwt.decode(token); } jwt.decode(token);`,
      ['jwt-decode'],
    ],
    ['pure logging decode', 'console.log(jwt.decode(token));', []],
    ['pure logging claim projection', 'console.info(jwt.decode(token).sub);', []],
    ['stored decode is not pure logging', 'const claims = jwt.decode(token); console.log(claims);', ['jwt-decode']],
    ['transformed logging is not pure logging', 'console.log(authorize(jwt.decode(token)));', ['jwt-decode']],
    ['returned decode remains a sink', 'return jwt.decode(token).role;', ['jwt-decode']],
    ['unrelated decode method', 'other.decode(token);', []],
    ['locally shadowed jwt receiver', 'const jwt = {}; jwt.decode(token);', []],
    [
      'locally shadowed verify function',
      'const jwtVerify = () => {}; jwtVerify(token, key); jwt.decode(token);',
      ['jwt-decode'],
    ],
    ['options object constant', `const options = ${safeHS}; jwt.verify(token, key, options); jwt.decode(token);`, []],
    [
      'options allowlist constant',
      `const algorithms = ['RS256']; jwt.verify(token, key, { algorithms }); jwt.decode(token);`,
      [],
    ],
    [
      'options mutated before verification',
      `const options = ${safeHS}; options.algorithms = ['none']; jwt.verify(token, key, options);`,
      ['jwt-verify'],
    ],
    [
      'unknown options spread',
      `jwt.verify(token, key, { ...req.body.options, algorithms: ['HS256'] });`,
      ['jwt-verify'],
    ],
    [
      'known safe options spread',
      `const options = ${safeHS}; jwt.verify(token, key, { ...options }); jwt.decode(token);`,
      [],
    ],
    [
      'dynamic algorithm is not proven safe',
      'jwt.verify(token, key, { algorithms: req.body.algorithms });',
      ['jwt-verify'],
    ],
    [
      'dynamic expiration is not proven safe',
      `jwt.verify(token, key, { algorithms: ['HS256'], ignoreExpiration: flag });`,
      ['jwt-verify'],
    ],
    ['empty options list is not safe', 'jwt.verify(token, key, {algorithms: []});', ['jwt-verify']],
    ['MD5 password hashing', `crypto.createHash('md5').update(password).digest('hex');`, ['weak-hash']],
    ['SHA1 password hashing', `crypto.createHash('sha1').update(password);`, ['weak-hash']],
    ['SHA-1 alias hashing', `crypto.createHash('SHA-1').update(password);`, ['weak-hash']],
    ['hash instance alias', `const hash = crypto.createHash('md5'); hash.update(req.body.password);`, ['weak-hash']],
    ['request secret hashing', `crypto.createHash('md5').update(req.body.secret);`, ['weak-hash']],
    [
      'destructured password hashing',
      `const { password: pwd } = req.body; crypto.createHash('md5').update(pwd);`,
      ['weak-hash'],
    ],
    ['SHA256 hashing', `crypto.createHash('sha256').update(password);`, []],
    ['SHA512 hashing', `crypto.createHash('sha512').update(password);`, []],
    ['constant MD5 for a public checksum', `crypto.createHash('md5').update('public asset');`, []],
    ['non-secret filename checksum', `crypto.createHash('md5').update(req.body.filename);`, []],
    ['scrypt derivation', `crypto.scrypt(password, salt, 64, callback);`, []],
    ['PBKDF2 derivation', `crypto.pbkdf2(password, salt, 100000, 64, 'sha512', callback);`, []],
    ['argon2 derivation', `argon2.hash(password);`, []],
    ['deprecated cipher construction', `crypto.createCipher('aes192', password);`, ['legacy-cipher']],
    ['explicit IV cipher API', `crypto.createCipheriv('aes-256-gcm', key, iv);`, []],
    ['HTTPS disabled verification', `new https.Agent({ rejectUnauthorized: false });`, ['tls-verification']],
    ['HTTPS enabled verification', `new https.Agent({ rejectUnauthorized: true });`, []],
    ['HTTPS default verification', 'new https.Agent({});', []],
    [
      'TLS disabled verification',
      `tls.connect({ host: 'example.test', rejectUnauthorized: false });`,
      ['tls-verification'],
    ],
    ['TLS positional options', `tls.connect(443, 'example.test', {rejectUnauthorized: false});`, ['tls-verification']],
    ['TLS enabled verification', `tls.connect({rejectUnauthorized: true});`, []],
    ['TLS default verification', 'tls.connect({});', []],
    ['ordinary Agent is unrelated', 'new other.Agent({rejectUnauthorized: false});', []],
    ['timing-unsafe secret equality', 'candidateSecret === storedSecret;', ['timing-compare']],
    ['constant-time secret comparison', 'crypto.timingSafeEqual(candidateSecret, storedSecret);', []],
    ['ordinary claim equality', `req.body.role === 'admin';`, []],
  ]
  for (const [name, source, expected] of cases) {
    it(name, () => assert.deepStrictEqual(inspect(source), expected))
  }

  const moduleCases: Case[] = [
    [
      'CommonJS JWT alias',
      `const tokens = require('jsonwebtoken'); function f(token) { tokens.decode(token); }`,
      ['jwt-decode'],
    ],
    [
      'destructured JWT aliases',
      `const { verify: check, decode: unpack } = require('jsonwebtoken'); function f(token) { check(token, key, ${safeHS}); unpack(token); }`,
      [],
    ],
    [
      'ESM default JWT import',
      `import tokens from 'jsonwebtoken'; function f(token) { return tokens.decode(token); }`,
      ['jwt-decode'],
    ],
    [
      'ESM namespace jose import',
      `import * as tokens from 'jose'; async function f(token) { await tokens.jwtVerify(token, key, ${safeRS}); tokens.decodeJwt(token); }`,
      [],
    ],
    [
      'awaited jose named import',
      `import { jwtVerify as check, decodeJwt as unpack } from 'jose'; async function f(token) { await check(token, key, ${safeRS}); unpack(token); }`,
      [],
    ],
    [
      'unawaited jose verification',
      `async function f(token) { jose.jwtVerify(token, key, ${safeRS}); jose.decodeJwt(token); }`,
      ['jwt-decode'],
    ],
    [
      'awaited jose without algorithms',
      `async function f(token) { await jose.jwtVerify(token, key); jose.decodeJwt(token); }`,
      ['jwt-verify', 'jwt-decode'],
    ],
    [
      'node crypto named import',
      `import { createHash as hash } from 'node:crypto'; function f(password) { hash('md5').update(password); }`,
      ['weak-hash'],
    ],
    [
      'node HTTPS require alias',
      `const transport = require('node:https'); new transport.Agent({rejectUnauthorized:false});`,
      ['tls-verification'],
    ],
    [
      'node TLS destructuring',
      `const { connect } = require('node:tls'); connect({rejectUnauthorized:false});`,
      ['tls-verification'],
    ],
    ['process argv token', 'jwt.decode(process.argv[2]);', ['jwt-decode']],
    ['process environment password', `crypto.createHash('md5').update(process.env.PASSWORD);`, ['weak-hash']],
    ['source location with comments', '// header\nfunction f(token) {\n jwt.decode(token);\n}', ['jwt-decode']],
  ]
  for (const [name, source, expected] of moduleCases) {
    it(name, () =>
      assert.deepStrictEqual(
        analyzeJwtCrypto(source).map((issue) => issue.rule.kind),
        expected
      )
    )
  }

  it('handles TypeScript annotations and assertions', () => {
    const source = `import jwt from 'jsonwebtoken'; function f(token: string, key: string) { jwt.verify(token, key, ${safeHS} as const); return jwt.decode(token!); }`
    assert.deepStrictEqual(analyzeJwtCrypto(source, 'handler.ts'), [])
  })
  it('retains precise source and sink coordinates', () => {
    const [issue] = analyzeJwtCrypto('function f(token) {\n  return jwt.decode(token);\n}')
    assert.strictEqual(issue.node.loc?.start.line, 2)
    assert.strictEqual(issue.node.loc?.start.column, 9)
    assert.strictEqual(issue.source?.loc?.start.line, 1)
  })
  it('reports malformed source rather than returning a safe result', () => {
    assert.throws(() => analyzeJwtCrypto('function {'))
  })
  it('uses the configured sink list', () => {
    assert.deepStrictEqual(analyzeJwtCrypto('function f(token) { jwt.decode(token); }', 'input.js', []), [])
  })
  it('sample configuration exactly matches built-in fallback', () => {
    const config = JSON.parse(
      fs.readFileSync(path.join(root, 'resource/example-rule-config/rule_config_js_jwt_crypto_guard.json'), 'utf8')
    )
    assert.deepStrictEqual(config[0].checkerIds, [CHECKER_ID])
    assert.deepStrictEqual(config[0].sinks.FuncCallTaintSink, DEFAULT_GUARD_RULES)
  })
  it('invalidates a token member after an unknown property write', () => {
    assert.deepStrictEqual(
      inspect(`jwt.verify(req.body.token, key, ${safeHS}); req.body[flag] = otherToken; jwt.decode(req.body.token);`),
      ['jwt-decode']
    )
  })
  it('does not trust an algorithm array after a mutation', () => {
    assert.deepStrictEqual(
      inspect(`const algorithms = ['HS256']; algorithms.push('none'); jwt.verify(token, key, {algorithms});`),
      ['jwt-verify']
    )
  })
  it('does not trust options passed to a helper that could mutate them', () => {
    assert.deepStrictEqual(inspect(`const options = ${safeHS}; configure(options); jwt.verify(token, key, options);`), [
      'jwt-verify',
    ])
  })
  it('registers immediately after the required Python anchor', () => {
    const config = JSON.parse(fs.readFileSync(path.join(root, 'resource/checker/checker-config.json'), 'utf8'))
    const index = config.findIndex((entry: { checkerId: string }) => entry.checkerId === CHECKER_ID)
    assert.strictEqual(config[index - 1].checkerId, 'taint_flow_python_input')
    const packs = fs.readFileSync(path.join(root, 'resource/checker/checker-pack-config.json'), 'utf8')
    assert.strictEqual(packs.includes(CHECKER_ID), false)
  })
})

interface SarifResult {
  message: { text: string }
  sinkInfo: { checkerId: string; cwe: string; fsig: string }
  locations: Array<{
    physicalLocation: { artifactLocation: { uri: string }; region: { startLine: number; startColumn: number } }
  }>
  codeFlows: Array<{ threadFlows: Array<{ locations: unknown[] }> }>
}

describe('real JS analyzer CLI and SARIF integration', function () {
  this.timeout(180000)
  let workspace: string
  const reports = new Map<string, SarifResult[]>()
  const fixtures: Array<[string, string, number]> = [
    [
      'decode.js',
      `const jwt = require('jsonwebtoken'); function handle(req) { return jwt.decode(req.headers.authorization); }`,
      1,
    ],
    [
      'weak-verify.js',
      `const jwt = require('jsonwebtoken'); function handle(token) { return jwt.verify(token, key); }`,
      1,
    ],
    [
      'none.js',
      `const jwt = require('jsonwebtoken'); function handle(token) { jwt.verify(token, key, {algorithms:['HS256','none']}); return jwt.decode(token); }`,
      2,
    ],
    [
      'confusion.js',
      `const jwt = require('jsonwebtoken'); function handle(token) { jwt.verify(token, key, {algorithms:['HS256','RS256']}); }`,
      1,
    ],
    [
      'expiration.js',
      `const jwt = require('jsonwebtoken'); function handle(token) { jwt.verify(token, key, {algorithms:['HS256'],ignoreExpiration:true}); }`,
      1,
    ],
    [
      'late.js',
      `const jwt = require('jsonwebtoken'); function handle(token) { const claims = jwt.decode(token); ${verify} return claims; }`,
      1,
    ],
    [
      'different.js',
      `const jwt = require('jsonwebtoken'); function handle(token, otherToken) { jwt.verify(otherToken, key, ${safeHS}); return jwt.decode(token); }`,
      1,
    ],
    [
      'hash.js',
      `const crypto = require('node:crypto'); function handle(password) { return crypto.createHash('md5').update(password).digest('hex'); }`,
      1,
    ],
    [
      'sha1.js',
      `const crypto = require('crypto'); function handle(req) { return crypto.createHash('sha1').update(req.body.password); }`,
      1,
    ],
    [
      'cipher.js',
      `const crypto = require('crypto'); function handle(password) { return crypto.createCipher('aes192',password); }`,
      1,
    ],
    [
      'agent.js',
      `const https = require('https'); function handle() { return new https.Agent({rejectUnauthorized:false}); }`,
      1,
    ],
    [
      'tls.js',
      `const tls = require('node:tls'); function handle() { return tls.connect({rejectUnauthorized:false}); }`,
      1,
    ],
    [
      'safe.js',
      `const jwt=require('jsonwebtoken'); const crypto=require('crypto'); const https=require('https'); function handle(token,password){${verify} jwt.decode(token); crypto.createHash('sha256').update(password); crypto.scrypt(password,salt,64,callback); return new https.Agent({rejectUnauthorized:true});}`,
      0,
    ],
    ['logging.js', `const jwt=require('jsonwebtoken'); function handle(token){ console.log(jwt.decode(token)); }`, 0],
    [
      'typed.ts',
      `import jwt from 'jsonwebtoken'; export function handle(token: string) { return jwt.decode(token); }`,
      1,
    ],
    [
      'jose.js',
      `const jose=require('jose'); async function handle(token){await jose.jwtVerify(token,key,${safeRS}); return jose.decodeJwt(token);}`,
      0,
    ],
    [
      'catch.js',
      `const jwt=require('jsonwebtoken'); function handle(token){try{${verify}}catch(e){} return jwt.decode(token);}`,
      1,
    ],
  ]

  before(() => {
    fs.mkdirSync(path.join(root, 'report'), { recursive: true })
    workspace = fs.mkdtempSync(path.join(root, 'report', 'jwt-crypto-'))
    const sourceDir = path.join(workspace, 'fixtures')
    fs.mkdirSync(sourceDir)
    for (const [filename, source] of fixtures) fs.writeFileSync(path.join(sourceDir, filename), source)
    for (const mode of ['fallback', 'configured']) {
      const output = path.join(workspace, mode)
      const args = [
        '-r',
        'tsx/cjs',
        'src/main.ts',
        '--sourcePath',
        sourceDir,
        '--language',
        'javascript',
        '--analyzer',
        'JavaScriptAnalyzer',
        '--checkerIds',
        CHECKER_ID,
        '--entrypointMode',
        'ONLY_CUSTOM',
        '--workerCount',
        '1',
        '--report',
        output,
      ]
      if (mode === 'configured')
        args.push('--ruleConfigFile', 'resource/example-rule-config/rule_config_js_jwt_crypto_guard.json')
      const run = spawnSync(process.execPath, args, {
        cwd: root,
        encoding: 'utf8',
        timeout: 90000,
        maxBuffer: 8 * 1024 * 1024,
      })
      assert.ifError(run.error)
      assert.strictEqual(run.status, 0, `${run.stdout}\n${run.stderr}`)
      assert.match(run.stdout + run.stderr, new RegExp(`Successfully loaded 1 checker.*${CHECKER_ID}`))
      const sarif = JSON.parse(fs.readFileSync(path.join(output, 'report.sarif'), 'utf8'))
      assert.strictEqual(sarif.version, '2.1.0')
      reports.set(
        mode,
        sarif.runs.flatMap((run: { results: SarifResult[] }) => run.results)
      )
    }
  })

  after(() => {
    if (workspace) fs.rmSync(workspace, { recursive: true, force: true })
  })

  for (const mode of ['fallback', 'configured']) {
    for (const [filename, , expected] of fixtures) {
      it(`${mode}: ${filename} has ${expected} SARIF findings`, () => {
        const actual = reports
          .get(mode)!
          .filter(
            (result) =>
              path.basename(result.locations[0].physicalLocation.artifactLocation.uri.replace(/\\/g, '/')) === filename
          )
        assert.strictEqual(actual.length, expected)
      })
    }
    it(`${mode}: preserves actionable sink identity, location and trace`, () => {
      const results = reports.get(mode)!
      assert.strictEqual(
        results.length,
        fixtures.reduce((total, [, , count]) => total + count, 0)
      )
      for (const result of results) {
        assert.strictEqual(result.sinkInfo.checkerId, CHECKER_ID)
        assert.match(result.message.text, /^CWE-(347|295|328|327|208):/)
        assert.ok(result.locations[0].physicalLocation.region.startLine >= 1)
        assert.ok(result.locations[0].physicalLocation.region.startColumn >= 1)
        assert.ok(result.codeFlows[0].threadFlows[0].locations.length >= 1)
      }
    })
  }
  it('configured rules and fallback produce the same SARIF findings', () => {
    const normalize = (results: SarifResult[]) =>
      results
        .map((result) => [
          path.basename(result.locations[0].physicalLocation.artifactLocation.uri.replace(/\\/g, '/')),
          result.sinkInfo.fsig,
          result.message.text,
        ])
        .sort()
    assert.deepStrictEqual(normalize(reports.get('fallback')!), normalize(reports.get('configured')!))
  })
})
