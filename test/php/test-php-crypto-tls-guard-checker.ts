import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { before, describe, it } from 'mocha'
import {
  DEFAULT_PHP_CRYPTO_TLS_POLICY,
  PHP_CRYPTO_TLS_CHECKER_ID,
  PhpCryptoTlsGuardScanner,
  loadPhpCryptoTlsPolicy,
  type PhpNode,
} from '../../src/checker/taint/php/php-crypto-tls-guards'

const Builder = require('../../src/engine/parser/php/php-ast-builder')
const ROOT = path.resolve(__dirname, '../..')
const ARTIFACTS = path.join(ROOT, 'logs/pr56-validation-artifacts')
const RULES = path.join(ROOT, 'resource/example-rule-config/rule_config_php_crypto_tls_guard.json')

function scan(source: string, overrides?: unknown): string[] {
  const ast = Builder.parseSingleFile(`<?php\n${source}`, { sourcefile: 'crypto-guard.php' }) as PhpNode
  assert.strictEqual(ast.type, 'CompileUnit')
  return new PhpCryptoTlsGuardScanner(loadPhpCryptoTlsPolicy(overrides)).scan(ast).map((issue) => issue.cwe)
}

describe('PHP crypto/TLS guard checker', function () {
  this.timeout(120000)

  before(async function () {
    fs.mkdirSync(ARTIFACTS, { recursive: true })
    await Builder.ensureInitialized()
  })

  describe('TLS configuration', function () {
    for (const option of ['CURLOPT_SSL_VERIFYPEER', 'CURLOPT_SSL_VERIFYHOST']) {
      for (const value of ['false', '0']) {
        it(`detects ${option} = ${value} in direct and array options`, function () {
          assert.deepStrictEqual(scan(`curl_setopt($ch, ${option}, ${value});`), ['CWE-295'])
          assert.deepStrictEqual(scan(`curl_setopt_array($ch, [${option} => ${value}]);`), ['CWE-295'])
        })
      }
    }
    for (const option of ['verify_peer', 'verify_peer_name']) {
      it(`detects stream ${option} disabled through local options`, function () {
        assert.deepStrictEqual(
          scan(`$ssl = ['${option}' => false]; $opts = ['ssl' => $ssl]; stream_context_create($opts);`),
          ['CWE-295']
        )
      })
    }
    it('detects Guzzle constructors, aliases, and proven client requests', function () {
      assert.deepStrictEqual(
        scan(`use GuzzleHttp\\Client as HttpClient;
        $client = new HttpClient(['verify' => false]); $client->get('/resource', ['verify' => false]);`),
        ['CWE-295', 'CWE-295']
      )
      assert.deepStrictEqual(scan(`new \\GuzzleHttp\\Client(['verify' => false]);`), ['CWE-295'])
    })
    it('tracks option constants, array mutation, and possible disabled branch values', function () {
      assert.deepStrictEqual(
        scan(`$flag = CURLOPT_SSL_VERIFYPEER; $enabled = false; curl_setopt($ch, $flag, $enabled);`),
        ['CWE-295']
      )
      assert.deepStrictEqual(
        scan(
          `$opts = ['ssl' => ['verify_peer' => true]]; $opts['ssl']['verify_peer'] = false; stream_context_create($opts);`
        ),
        ['CWE-295']
      )
      assert.deepStrictEqual(
        scan(`$enabled = true; if ($debug) { $enabled = false; } curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, $enabled);`),
        ['CWE-295']
      )
    })
    it('supports reordered named cURL arguments', function () {
      assert.deepStrictEqual(scan(`curl_setopt(value: false, option: CURLOPT_SSL_VERIFYPEER, handle: $ch);`), [
        'CWE-295',
      ])
    })
  })

  describe('weak ciphers, hashes, and randomness', function () {
    for (const cipher of ['des-cbc', 'DES-EDE3-CBC', 'rc2-cbc', 'RC4', 'bf-cfb', 'AES-256-ECB']) {
      for (const operation of ['openssl_encrypt', 'openssl_decrypt']) {
        it(`detects ${operation} with ${cipher}`, function () {
          assert.deepStrictEqual(scan(`${operation}($data, '${cipher}', $key, 0, $iv);`), ['CWE-327'])
        })
      }
    }
    it('detects legacy mcrypt and constant-propagated weak modes', function () {
      assert.deepStrictEqual(scan(`mcrypt_encrypt($cipher, $key, $data, $mode);`), ['CWE-327'])
      assert.deepStrictEqual(scan(`$mode = 'aes-128-' . 'ecb'; openssl_encrypt($data, $mode, $key);`), ['CWE-327'])
    })
    for (const expression of [
      'md5($data)',
      'sha1($data)',
      "hash('md5', $data)",
      "hash('SHA1', $data)",
      '\\MD5($data)',
    ]) {
      it(`detects ${expression} in a password context`, function () {
        assert.deepStrictEqual(scan(`$passwordHash = ${expression};`), ['CWE-328'])
      })
    }
    for (const expression of ['rand()', 'mt_rand()', 'lcg_value()', 'uniqid()']) {
      it(`detects ${expression} in token, nonce, session, key, and salt contexts`, function () {
        for (const context of ['token', 'csrfNonce', 'sessionId', 'apiKey', 'salt']) {
          assert.deepStrictEqual(scan(`$${context} = ${expression};`), ['CWE-330'])
        }
      })
    }
    it('follows aliases, wrappers, return contexts, cookie values, and member assignments', function () {
      assert.deepStrictEqual(scan(`$value = uniqid(); $token = bin2hex($value); $csrf = $value;`), ['CWE-330'])
      assert.deepStrictEqual(scan(`function resetToken() { return sha1('data'); }`), ['CWE-328'])
      assert.deepStrictEqual(scan(`function sessionId() { return rand(); }`), ['CWE-330'])
      assert.deepStrictEqual(scan(`setcookie('session_id', uniqid());`), ['CWE-330'])
      assert.deepStrictEqual(scan(`$obj->apiKey = mt_rand(); $service->setToken(rand());`), ['CWE-330', 'CWE-330'])
      assert.deepStrictEqual(scan(`md5($password);`), ['CWE-328'])
    })
    it('reports a tainted hash algorithm even without a sensitive variable name', function () {
      assert.deepStrictEqual(scan(`$a = $_GET['algo']; $a2 = $a; hash($a2, $data);`), ['CWE-328'])
      assert.deepStrictEqual(scan(`function digest($algorithm, $data) { return hash($algorithm, $data); }`), [
        'CWE-328',
      ])
      assert.deepStrictEqual(scan(`hash(filter_input(INPUT_GET, 'algo'), $data);`), ['CWE-328'])
    })
  })

  describe('cookies', function () {
    for (const name of ['setcookie', 'setrawcookie']) {
      for (const flag of ['secure', 'httponly']) {
        it(`detects ${name} with ${flag} disabled in an options array or named argument`, function () {
          assert.deepStrictEqual(scan(`${name}('id', $value, ['${flag}' => false]);`), ['CWE-614'])
          assert.deepStrictEqual(scan(`${name}(name: 'id', value: $value, ${flag}: false);`), ['CWE-614'])
        })
      }
      it(`detects ${name} positional flags and deduplicates both disabled flags`, function () {
        assert.deepStrictEqual(scan(`${name}('id', $value, 0, '/', '', false, true);`), ['CWE-614'])
        assert.deepStrictEqual(scan(`${name}('id', $value, 0, '/', '', true, false);`), ['CWE-614'])
        assert.deepStrictEqual(scan(`${name}('id', $value, ['secure' => false, 'httponly' => false]);`), ['CWE-614'])
      })
    }
  })

  describe('safe alternatives and guard scope', function () {
    const safe: Array<[string, string]> = [
      [
        'verified cURL',
        `curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true); curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2); curl_setopt_array($ch, [CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2]);`,
      ],
      ['verified streams', `stream_context_create(['ssl' => ['verify_peer' => true, 'verify_peer_name' => true]]);`],
      ['verified Guzzle', `$c = new \\GuzzleHttp\\Client(['verify' => true]); $c->get('/', ['verify' => '/ca.pem']);`],
      [
        'GCM and CBC with random IVs',
        `openssl_encrypt($data, 'aes-256-gcm', $key, 0, random_bytes(12)); openssl_encrypt($data, 'aes-256-cbc', $key, 0, random_bytes(16));`,
      ],
      [
        'password hashing',
        `$password = password_hash($input, PASSWORD_DEFAULT); $secret = password_hash($input, PASSWORD_ARGON2ID);`,
      ],
      [
        'strong hashes and randomness',
        `$passwordHash = hash('sha256', $input); $token = bin2hex(random_bytes(32)); $nonce = random_int(1, PHP_INT_MAX);`,
      ],
      [
        'secure cookies',
        `setcookie('id', $value, ['secure' => true, 'httponly' => true]); setrawcookie('id', $value, 0, '/', '', true, true);`,
      ],
      ['omitted cookie flags', `setcookie('id', $value); setcookie('id', $value, ['samesite' => 'Strict']);`],
      [
        'nonsecurity hashes and randomness',
        `$checksum = md5($file); $digest = sha1($content); $offset = rand(); $layout = mt_rand(); $fraction = lcg_value(); $label = uniqid();`,
      ],
      [
        'unrelated APIs',
        `$obj->md5($password); $obj->curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false); new Vendor\\Client(['verify' => false]); $other->get('/', ['verify' => false]);`,
      ],
      [
        'strict allowlist branch',
        `$a = $_GET['algo']; if (in_array($a, ['sha256', 'sha512'], true)) { hash($a, $secret); }`,
      ],
      [
        'terminating rejection',
        `$a = $_GET['algo']; if (!in_array($a, ['sha256'], true)) { throw new Exception(); } hash($a, $secret);`,
      ],
      [
        'early return rejection',
        `function digest($a, $secret) { if (!in_array($a, ['sha256'], true)) { return; } hash($a, $secret); }`,
      ],
      [
        'strict equality disjunction',
        `$a = $_GET['algo']; if ($a === 'sha256' || $a === 'sha512') { hash($a, $secret); }`,
      ],
      [
        'allowlist conjunction',
        `$a = $_GET['algo']; if (in_array($a, ['sha256'], true) && $ready) { hash($a, $secret); }`,
      ],
      [
        'safe overwrite',
        `$secure = false; $secure = true; setcookie('id', $data, ['secure' => $secure, 'httponly' => true]);`,
      ],
    ]
    for (const [label, source] of safe) {
      it(`suppresses ${label}`, function () {
        assert.deepStrictEqual(scan(source), [])
      })
    }
    const unsafeGuards: Array<[string, string]> = [
      ['non-strict membership', `if (in_array($a, ['sha256'])) { hash($a, $data); }`],
      ['weak allowlist member', `if (in_array($a, ['sha256', 'md5'], true)) { hash($a, $data); }`],
      ['unchecked membership result', `in_array($a, ['sha256'], true); hash($a, $data);`],
      ['unrelated disjunct', `if (in_array($a, ['sha256'], true) || $admin) { hash($a, $data); }`],
      ['wrong variable', `if (in_array($other, ['sha256'], true)) { hash($a, $data); }`],
      [
        'guard followed by reassignment',
        `if (in_array($a, ['sha256'], true)) { $a = $_POST['algo']; hash($a, $data); }`,
      ],
      ['fallthrough after validation', `if (in_array($a, ['sha256'], true)) { hash($a, $data); } hash($a, $data);`],
      ['nonterminating rejection', `if (!in_array($a, ['sha256'], true)) { log_error(); } hash($a, $data);`],
      [
        'validation in another function',
        `function validate($a) { if (!in_array($a, ['sha256'], true)) { throw new Exception(); } } hash($a, $data);`,
      ],
    ]
    for (const [label, source] of unsafeGuards) {
      it(`does not suppress ${label}`, function () {
        assert.deepStrictEqual(scan(`$a = $_GET['algo']; ${source}`), ['CWE-328'])
      })
    }
    it('keeps unsafe branch alternatives and invalidates array guards on mutation', function () {
      assert.deepStrictEqual(
        scan(
          `$options = ['secure' => true]; if ($debug) { $options['secure'] = false; } setcookie('id', $value, $options);`
        ),
        ['CWE-614']
      )
      assert.deepStrictEqual(
        scan(
          `$a = $_GET['algo']; $allowed = ['sha256']; $allowed[] = 'md5'; if (in_array($a, $allowed, true)) { hash($a, $data); }`
        ),
        ['CWE-328']
      )
    })
  })

  describe('conditional guard regressions', function () {
    it('tracks ternary values and filters weak alternatives inside a strict guard', function () {
      assert.deepStrictEqual(
        scan(`$enabled = $debug ? false : true; curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, $enabled);`),
        ['CWE-295']
      )
      assert.deepStrictEqual(
        scan(`$a = $flag ? 'md5' : 'sha256'; if (in_array($a, ['sha256'], true)) { hash($a, $secret); }`),
        []
      )
    })
    it('honors short-circuit guards only for the protected operand', function () {
      assert.deepStrictEqual(scan(`$a = $_GET['algo']; in_array($a, ['sha256'], true) && hash($a, $secret);`), [])
      assert.deepStrictEqual(scan(`$a = $_GET['algo']; !in_array($a, ['sha256'], true) || hash($a, $secret);`), [])
      assert.deepStrictEqual(scan(`$a = $_GET['algo']; in_array($a, ['sha256'], true) || hash($a, $secret);`), [
        'CWE-328',
      ])
    })
    it('invalidates condition facts when validation is followed by an assignment', function () {
      assert.deepStrictEqual(
        scan(`$a = $_GET['algo']; if (in_array($a, ['sha256'], true) && ($a = $_POST['algo'])) { hash($a, $data); }`),
        ['CWE-328']
      )
    })
    it('preserves multiple appends and rejects untrusted allowlist spreads', function () {
      assert.deepStrictEqual(
        scan(
          `$a = $_GET['algo']; $allowed = ['sha256']; $allowed[] = 'md5'; $allowed[] = 'sha512'; if (in_array($a, $allowed, true)) { hash($a, $data); }`
        ),
        ['CWE-328']
      )
      assert.deepStrictEqual(
        scan(`$a = $_GET['algo']; if (in_array($a, ['sha256', ...$_GET['more']], true)) { hash($a, $data); }`),
        ['CWE-328']
      )
    })
  })

  describe('configuration and isolation', function () {
    it('ships an example exactly equal to the built-in fallback', function () {
      assert.deepStrictEqual(JSON.parse(fs.readFileSync(RULES, 'utf8')), [
        { checkerIds: [PHP_CRYPTO_TLS_CHECKER_ID], phpCryptoTlsGuard: DEFAULT_PHP_CRYPTO_TLS_POLICY },
      ])
    })
    it('supports explicit rule family selection and rejects invalid overrides', function () {
      assert.deepStrictEqual(
        scan(`$token = rand(); curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);`, { enabledCWEs: ['CWE-295'] }),
        ['CWE-295']
      )
      assert.deepStrictEqual(scan(`$token = rand();`, { enabledCWEs: [] }), [])
      for (const invalid of [null, [], { weakHashFunctions: false }, { unknown: [] }, { weakCipherPatterns: ['['] }]) {
        assert.throws(() => loadPhpCryptoTlsPolicy(invalid))
      }
    })
    it('registers immediately after sanitizer and remains outside all default packs', function () {
      const registry = JSON.parse(fs.readFileSync(path.join(ROOT, 'resource/checker/checker-config.json'), 'utf8'))
      const index = registry.findIndex((entry: any) => entry.checkerId === 'sanitizer')
      assert.strictEqual(registry[index + 1].checkerId, PHP_CRYPTO_TLS_CHECKER_ID)
      assert.ok(
        !fs
          .readFileSync(path.join(ROOT, 'resource/checker/checker-pack-config.json'), 'utf8')
          .includes(PHP_CRYPTO_TLS_CHECKER_ID)
      )
    })
    it('does not cap findings or share scanner state across files', function () {
      const scanner = new PhpCryptoTlsGuardScanner()
      const ast = Builder.parseSingleFile(
        `<?php ${Array(128).fill('curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);').join('\n')}`
      )
      assert.strictEqual(scanner.scan(ast).length, 128)
      assert.deepStrictEqual(scanner.scan(Builder.parseSingleFile('<?php $token = random_bytes(32);')), [])
    })
  })

  describe('real PhpAnalyzer CLI / SARIF 2.1.0', function () {
    const vulnerable = `<?php
function configuration($ch, $data, $secret) {
  curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
  curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);
  curl_setopt_array($ch, [CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0]);
  stream_context_create(['ssl' => ['verify_peer' => false]]);
  stream_context_create(['ssl' => ['verify_peer_name' => false]]);
  $client = new \\GuzzleHttp\\Client(['verify' => false]);
  $client->get('/', ['verify' => false]);
  openssl_encrypt($data, 'des-cbc', $secret);
  openssl_decrypt($data, 'AES-128-ECB', $secret);
  mcrypt_encrypt($cipher, $secret, $data, $mode);
  $password = md5($secret);
  $token = sha1($data);
  $secretHash = hash('md5', $data);
  hash($_GET['algo'], $data);
  $csrf = rand();
  $nonce = mt_rand();
  $sessionId = uniqid();
  $salt = lcg_value();
  setcookie('id', $data, ['secure' => false]);
  setrawcookie('id', $data, 0, '/', '', true, false);
}
`
    function cli(label: string, source: string, explicit: boolean, overrideFile?: string): any {
      const sourceDir = path.join(ARTIFACTS, `${label}-source`)
      const mode = explicit ? 'explicit' : 'fallback'
      const reportDir = path.join(ARTIFACTS, `${label}-${mode}-report`)
      fs.mkdirSync(sourceDir, { recursive: true })
      fs.writeFileSync(path.join(sourceDir, 'fixture.php'), source)
      const args = [
        '--require',
        'tsx/cjs',
        path.join(ROOT, 'src/main.ts'),
        sourceDir,
        '--analyzer',
        'PhpAnalyzer',
        '--checkerIds',
        PHP_CRYPTO_TLS_CHECKER_ID,
        '--report',
        reportDir,
        '--taintTraceOutputStrategy',
        'full',
      ]
      if (explicit) args.push('--ruleConfigFile', overrideFile || RULES)
      const child = spawnSync(process.execPath, args, {
        cwd: ROOT,
        encoding: 'utf8',
        timeout: 90000,
        maxBuffer: 8 * 1024 * 1024,
      })
      fs.writeFileSync(path.join(ARTIFACTS, `${label}-${mode}-cli.log`), `${child.stdout || ''}\n${child.stderr || ''}`)
      assert.ifError(child.error)
      assert.strictEqual(child.status, 0, child.stderr || child.stdout)
      const report = JSON.parse(fs.readFileSync(path.join(reportDir, 'report.sarif'), 'utf8'))
      assert.strictEqual(report.version, '2.1.0')
      assert.strictEqual(report.runs.length, 1)
      const summary = JSON.parse(fs.readFileSync(path.join(reportDir, 'scan_summary.json'), 'utf8'))
      assert.strictEqual(summary.fileCount, 1)
      return report
    }

    it('produces exactly equal fallback and explicit-rule SARIF for all five families', function () {
      // Both invocations scan the exact same file so paths and node hashes also match.
      const fallback = cli('parity', vulnerable, false)
      const explicit = cli('parity', vulnerable, true)
      assert.deepStrictEqual(explicit, fallback)
      const results = fallback.runs[0].results
      assert.strictEqual(results.length, 20)
      const counts: Record<string, number> = {}
      for (const result of results) {
        const cwe = result.message.text.split(':')[0]
        counts[cwe] = (counts[cwe] || 0) + 1
        assert.ok(result.locations[0].physicalLocation.region.startLine > 0)
        assert.ok(result.locations[0].physicalLocation.artifactLocation.uri.endsWith('fixture.php'))
        assert.ok(result.codeFlows[0].threadFlows[0].locations.length > 0)
        assert.deepStrictEqual(result.sinkInfo.attribute, [cwe])
      }
      assert.deepStrictEqual(counts, { 'CWE-295': 7, 'CWE-327': 3, 'CWE-328': 4, 'CWE-330': 4, 'CWE-614': 2 })
    })
    it('produces exactly equal empty SARIF for safe patterns', function () {
      const source = `<?php function safeConfiguration($data, $key) {
        curl_setopt_array($ch, [CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2]);
        stream_context_create(['ssl' => ['verify_peer' => true, 'verify_peer_name' => true]]);
        new \\GuzzleHttp\\Client(['verify' => true]);
        openssl_encrypt($data, 'aes-256-gcm', $key, 0, random_bytes(12));
        openssl_encrypt($data, 'aes-256-cbc', $key, 0, random_bytes(16));
        $password = password_hash($data, PASSWORD_DEFAULT);
        $password = password_hash($data, PASSWORD_ARGON2ID);
        $token = hash('sha256', $data); $salt = random_bytes(16); $nonce = random_int(1, 1000);
        setcookie('id', $data, ['secure' => true, 'httponly' => true]);
        $a = $_GET['algo']; if (!in_array($a, ['sha256', 'sha512'], true)) { throw new Exception(); }
        hash($a, $data);
      }`
      const fallback = cli('safe-parity', source, false)
      const explicit = cli('safe-parity', source, true)
      assert.deepStrictEqual(explicit, fallback)
      assert.deepStrictEqual(fallback.runs[0].results, [])
    })
    it('honors an external policy through the actual CLI', function () {
      const file = path.join(ARTIFACTS, 'tls-only-rules.json')
      fs.writeFileSync(
        file,
        JSON.stringify([{ checkerIds: [PHP_CRYPTO_TLS_CHECKER_ID], phpCryptoTlsGuard: { enabledCWEs: ['CWE-295'] } }])
      )
      const result = cli('tls-only', vulnerable, true, file)
      assert.strictEqual(result.runs[0].results.length, 7)
      assert.ok(result.runs[0].results.every((item: any) => item.message.text.startsWith('CWE-295:')))
    })
  })
})
