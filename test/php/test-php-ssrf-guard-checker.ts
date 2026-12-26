import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { before, describe, it } from 'mocha'
import { inspectPhpSsrfCall, PHP_SSRF_SINK_RULES, type PhpNode } from '../../src/checker/taint/php/php-ssrf-guards'

const { Parser } = require('@ant-yasa/uast-parser-php')
const parser = new Parser()
const root = path.resolve(__dirname, '../..')

function nodes(node: PhpNode, parent?: PhpNode): PhpNode[] {
  if (parent) Object.defineProperty(node, 'parent', { value: parent, configurable: true })
  const result = [node]
  for (const [key, value] of Object.entries(node)) {
    if (['parent', 'loc', '_meta', 'comments'].includes(key)) continue
    for (const child of Array.isArray(value) ? value : [value]) {
      if (child && typeof child === 'object' && typeof child.type === 'string') result.push(...nodes(child, node))
    }
  }
  return result
}

function inspect(code: string): NonNullable<ReturnType<typeof inspectPhpSsrfCall>>[] {
  const ast = parser.parse(`<?php ${code}`, { sourcefile: 'ssrf-test.php' })
  return nodes(ast).flatMap((node) => {
    const result = inspectPhpSsrfCall(node, ast)
    return result ? [result] : []
  })
}

const parsed = '$parts = parse_url($url);'
const scheme = "if (!in_array($parts['scheme'], ['http', 'https'], true)) { return; }"
const host = "if (!in_array($parts['host'], ['api.example.com'], true)) { return; }"
const publicIp =
  "$ip = gethostbyname($parts['host']); if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) { return; }"
const noRedirects = '$ch = curl_init(); curl_setopt_array($ch, [CURLOPT_FOLLOWLOCATION => false]);'
const curlSink = 'curl_setopt($ch, CURLOPT_URL, $url);'
const sink = 'file_get_contents($url);'

describe('PHP SSRF destination guards (real PHP UAST)', function () {
  before(async function () {
    await parser.init()
  })

  const destinations: [string, string, number][] = [
    ['curl_init', 'curl_init($url);', 0],
    ['curl_setopt URL', curlSink, 2],
    ['file_get_contents', sink, 0],
    ['fopen', "fopen($url, 'r');", 0],
    ['fsockopen', 'fsockopen($url, 80);', 0],
    ['stream_socket_client', 'stream_socket_client($url);', 0],
    ['get_headers', 'get_headers($url);', 0],
    ['getimagesize', 'getimagesize($url);', 0],
    ['SimpleXMLElement URL mode', 'new SimpleXMLElement($url, 0, true);', 0],
    ['SimpleXMLElement unknown URL mode', 'new SimpleXMLElement($url, 0, $isUrl);', 0],
    ['Guzzle request', "$c = new \\GuzzleHttp\\Client(); $c->request('GET', $url);", 1],
    ['Guzzle get', '$c = new \\GuzzleHttp\\Client(); $c->get($url);', 0],
    ['Guzzle post', '$c = new \\GuzzleHttp\\Client(); $c->post($url);', 0],
    ['Guzzle imported alias', 'use GuzzleHttp\\Client as Transport; $c = new Transport(); $c->get($url);', 0],
    ['Symfony static request', "HttpClient::request('GET', $url);", 1],
    [
      'Symfony factory request',
      "$c = \\Symfony\\Component\\HttpClient\\HttpClient::create(); $c->request('GET', $url);",
      1,
    ],
    ['Laravel get', 'Http::get($url);', 0],
    ['Laravel post', 'Http::post($url);', 0],
    ['Laravel send', "Http::send('GET', $url);", 1],
    ['WordPress get', 'wp_remote_get($url);', 0],
    ['WordPress post', 'wp_remote_post($url);', 0],
    ['WordPress request', 'wp_remote_request($url);', 0],
    ['WordPress safe wrapper without guards', 'wp_safe_remote_get($url);', 0],
    ['case insensitive PHP function', '\\FiLe_GeT_ConTenTs($url);', 0],
  ]
  for (const [label, code, argument] of destinations) {
    it(`identifies the destination of ${label}`, function () {
      const results = inspect(code)
      assert.strictEqual(results.length, 1)
      assert.deepStrictEqual(results[0].sink.args, [argument])
      assert.strictEqual(results[0].guarded, false)
    })
  }

  const nonSinks: [string, string][] = [
    ['non-URL cURL option', 'curl_setopt($ch, CURLOPT_TIMEOUT, $url);'],
    ['XML text mode', 'new SimpleXMLElement($url);'],
    ['explicit false XML flag', 'new SimpleXMLElement($url, 0, false);'],
    ['zero XML flag', 'new SimpleXMLElement($url, 0, 0);'],
    ['unrelated get method', '$repository->get($url);'],
    ['unrelated request method', "$repository->request('GET', $url);"],
    ['local Client class', '$c = new Client(); $c->get($url);'],
    ['no destination argument', 'curl_init();'],
  ]
  for (const [label, code] of nonSinks)
    it(`excludes ${label}`, function () {
      assert.strictEqual(inspect(code).length, 0)
    })

  const safe: [string, string][] = [
    ['redirect restriction before URL validation', noRedirects + parsed + scheme + publicIp + curlSink],
    ['strict host and scheme allowlists', parsed + scheme + host + sink],
    ['exact host comparison', parsed + scheme + "if ($parts['host'] !== 'api.example.com') { return; }" + sink],
    [
      'reversed exact host comparison',
      parsed + scheme + "if ('api.example.com' !== $parts['host']) { return; }" + sink,
    ],
    ['exact HTTPS scheme', parsed + "if ($parts['scheme'] !== 'https') { return; }" + host + sink],
    [
      'combined terminating disjunction',
      parsed +
        "if (!in_array($parts['scheme'], ['http','https'], true) || $parts['host'] !== 'api.example.com') { return; }" +
        sink,
    ],
    [
      'throw on invalid host',
      parsed + scheme + "if ($parts['host'] !== 'api.example.com') { throw new Exception(); }" + sink,
    ],
    ['exit on invalid host', parsed + scheme + "if ($parts['host'] !== 'api.example.com') { exit; }" + sink],
    ['die on invalid host', parsed + scheme + "if ($parts['host'] !== 'api.example.com') { die('invalid'); }" + sink],
    [
      'positive branch domination',
      parsed +
        "if (in_array($parts['scheme'], ['http','https'], true) && $parts['host'] === 'api.example.com') { " +
        sink +
        '}',
    ],
    [
      'terminating alternative',
      parsed +
        "if (in_array($parts['scheme'], ['http','https'], true) && $parts['host'] === 'api.example.com') {} else { return; }" +
        sink,
    ],
    [
      'strict boolean comparison',
      parsed + "if (in_array($parts['scheme'], ['http','https'], true) === false) { return; }" + host + sink,
    ],
    [
      'direct parsed components',
      "$host = parse_url($url, PHP_URL_HOST); $scheme = parse_url($url, PHP_URL_SCHEME); if ($host !== 'api.example.com' || $scheme !== 'https') { return; }" +
        sink,
    ],
    [
      'component aliases',
      parsed +
        "$host = $parts['host']; $scheme = $parts['scheme']; if ($host !== 'api.example.com' || $scheme !== 'https') { return; }" +
        sink,
    ],
    ['URL alias before validation', '$copy = $url;' + parsed + scheme + host + 'file_get_contents($copy);'],
    ['fixed rawurlencode path', "$url = 'https://api.example.com/v1/items/' . rawurlencode($id);" + sink],
    ['fixed urlencode query', "$url = 'https://api.example.com/v1/?id=' . urlencode($id);" + sink],
    [
      'multiple encoded segments',
      "$url = 'https://api.example.com/v1/' . rawurlencode($id) . '?q=' . urlencode($q);" + sink,
    ],
    ['inline fixed path', "file_get_contents('https://api.example.com/v1/' . rawurlencode($_GET['id']));"],
    ['public resolution and cURL array redirect option', parsed + scheme + publicIp + noRedirects + curlSink],
    [
      'public resolution and individual cURL option',
      parsed + scheme + publicIp + '$ch = curl_init(); curl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);' + curlSink,
    ],
    ['public resolution and WordPress safe transport', parsed + scheme + publicIp + 'wp_safe_remote_get($url);'],
    [
      'IP filter strict false comparison',
      parsed +
        scheme +
        "$ip = gethostbyname($parts['host']); if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) { return; }" +
        noRedirects +
        curlSink,
    ],
    [
      'DNS A record IP field',
      parsed +
        scheme +
        "$records = dns_get_record($parts['host'], DNS_A); $ip = $records[0]['ip']; if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) { return; }" +
        noRedirects +
        curlSink,
    ],
    [
      'DNS AAAA record IPv6 field',
      parsed +
        scheme +
        "$records = dns_get_record($parts['host'], DNS_AAAA); $ip = $records[0]['ipv6']; if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) { return; }" +
        noRedirects +
        curlSink,
    ],
  ]
  for (const [label, code] of safe) {
    it(`recognizes ${label}`, function () {
      const results = inspect(code)
      assert.strictEqual(results.length, 1)
      assert.strictEqual(results[0].guarded, true)
    })
  }

  const unsafe: [string, string][] = [
    [
      'nullable IP filter with a false-only rejection',
      parsed +
        scheme +
        "$ip = gethostbyname($parts['host']); if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE | FILTER_NULL_ON_FAILURE) === false) { return; }" +
        noRedirects +
        curlSink,
    ],
    [
      'different URL-producing calls',
      '$parts = parse_url(readline());' + scheme + host + 'file_get_contents(readline());',
    ],
    [
      'different dynamic superglobal keys',
      '$parts = parse_url($_GET[next_key()]);' + scheme + host + 'file_get_contents($_GET[other_key()]);',
    ],
    ['unmodeled helper mutation', parsed + scheme + host + 'change_destination($url);' + sink],
    ['reference alias mutation', '$alias =& $url;' + parsed + scheme + host + "$alias = $_GET['other'];" + sink],
    [
      'stale parsed URL in a loop',
      parsed + '$active = true; while ($active) {' + scheme + host + sink + "$url = $_GET['other']; $active = false; }",
    ],
    [
      'conditional redirect re-enable',
      parsed +
        scheme +
        publicIp +
        noRedirects +
        'if ($flag) { curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true); }' +
        curlSink,
    ],
    ['URL syntax validation alone', 'if (!filter_var($url, FILTER_VALIDATE_URL)) { return; }' + sink],
    ['ambiguous trusted prefix', "if (!str_starts_with($url, 'https://trusted.com')) { return; }" + sink],
    ['host substring', "if (strpos($url, 'trusted.com') === false) { return; }" + sink],
    ['scheme without host restriction', parsed + scheme + sink],
    ['host without scheme restriction', parsed + host + sink],
    [
      'loose scheme membership',
      parsed + "if (!in_array($parts['scheme'], ['http','https'])) { return; }" + host + sink,
    ],
    [
      'loose host membership',
      parsed + scheme + "if (!in_array($parts['host'], ['api.example.com'])) { return; }" + sink,
    ],
    ['loose host equality', parsed + scheme + "if ($parts['host'] != 'api.example.com') { return; }" + sink],
    [
      'unsafe allowed scheme',
      parsed + "if (!in_array($parts['scheme'], ['http','file'], true)) { return; }" + host + sink,
    ],
    ['dynamic host allowlist', parsed + scheme + "if (!in_array($parts['host'], [$allowed], true)) { return; }" + sink],
    [
      'nonterminating validation',
      parsed +
        "if (!in_array($parts['scheme'], ['http','https'], true) || $parts['host'] !== 'api.example.com') { error_log('invalid'); }" +
        sink,
    ],
    [
      'conditionally terminating validation',
      parsed + scheme + "if ($parts['host'] !== 'api.example.com') { if ($abort) { return; } }" + sink,
    ],
    ['late validation', parsed + sink + scheme + host],
    ['URL reassignment', parsed + scheme + host + "$url = $_GET['other'];" + sink],
    ['conditional URL reassignment', parsed + scheme + host + "$flag && ($url = $_GET['other']);" + sink],
    ['branch URL reassignment', parsed + scheme + host + "if ($flag) { $url = $_GET['other']; }" + sink],
    ['parsed host reassignment', parsed + scheme + host + "$parts['host'] = $_GET['other'];" + sink],
    ['different parsed URL', '$parts = parse_url($other);' + scheme + host + sink],
    [
      'different host parts',
      parsed + scheme + "$other = parse_url($url2); if ($other['host'] !== 'api.example.com') { return; }" + sink,
    ],
    ['guard in optional branch', parsed + 'if ($flag) {' + scheme + host + '}' + sink],
    [
      'conjunctive rejection checks',
      parsed +
        "if (!in_array($parts['scheme'], ['http','https'], true) && $parts['host'] !== 'api.example.com') { return; }" +
        sink,
    ],
    ['encoded whole URL', '$url = rawurlencode($url);' + sink],
    ['dynamic unencoded path', "$url = 'https://api.example.com/v1/' . $id;" + sink],
    ['encoded authority without slash', "$url = 'https://api.example.com' . rawurlencode($id);" + sink],
    ['dynamic scheme', "$url = $scheme . '://api.example.com/v1/' . rawurlencode($id);" + sink],
    ['public IP check without scheme', parsed + publicIp + noRedirects + curlSink],
    ['public IP check without redirects disabled', parsed + scheme + publicIp + '$ch = curl_init();' + curlSink],
    [
      'public IP check with redirects enabled',
      parsed + scheme + publicIp + '$ch = curl_init(); curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true);' + curlSink,
    ],
    [
      'redirects re-enabled',
      parsed + scheme + publicIp + noRedirects + 'curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true);' + curlSink,
    ],
    [
      'redirect option for different handle',
      parsed + scheme + publicIp + noRedirects + '$other = curl_init(); curl_setopt($other, CURLOPT_URL, $url);',
    ],
    ['cURL handle reset', parsed + scheme + publicIp + noRedirects + 'curl_reset($ch);' + curlSink],
    [
      'private-range flag alone',
      parsed +
        scheme +
        "$ip = gethostbyname($parts['host']); if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE)) { return; }" +
        noRedirects +
        curlSink,
    ],
    [
      'reserved-range flag alone',
      parsed +
        scheme +
        "$ip = gethostbyname($parts['host']); if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_RES_RANGE)) { return; }" +
        noRedirects +
        curlSink,
    ],
    [
      'filter validates unrelated IP',
      parsed +
        scheme +
        '$ip = gethostbyname($other); if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) { return; }' +
        noRedirects +
        curlSink,
    ],
    ['IP variable reassignment', parsed + scheme + publicIp + "$ip = $_GET['other'];" + noRedirects + curlSink],
    [
      'host variable reassignment',
      parsed +
        scheme +
        "$host = $parts['host']; $ip = gethostbyname($host); if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) { return; } $host = $_GET['other'];" +
        noRedirects +
        curlSink,
    ],
    ['WordPress ordinary transport', parsed + scheme + publicIp + 'wp_remote_get($url);'],
    [
      'whole DNS record array validated',
      parsed +
        scheme +
        "$ip = dns_get_record($parts['host'], DNS_A); if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) { return; }" +
        noRedirects +
        curlSink,
    ],
    [
      'caught validation exception',
      parsed +
        'try {' +
        scheme +
        "if ($parts['host'] !== 'api.example.com') { throw new Exception(); }} catch (Exception $e) {}" +
        sink,
    ],
    ['guard in different function', 'function guard($url) {' + parsed + scheme + host + '}' + sink],
  ]
  for (const [label, code] of unsafe) {
    it(`retains the finding for ${label}`, function () {
      const results = inspect(code)
      assert.strictEqual(results.length, 1)
      assert.strictEqual(results[0].guarded, false)
    })
  }

  it('loads the opt-in registration at the required zero-conflict anchors', function () {
    const checkers = JSON.parse(fs.readFileSync(path.join(root, 'resource/checker/checker-config.json'), 'utf8'))
    const packs = JSON.parse(fs.readFileSync(path.join(root, 'resource/checker/checker-pack-config.json'), 'utf8'))
    assert.strictEqual(
      checkers[checkers.findIndex((item: any) => item.checkerId === 'taint_flow_go_http_input') + 1].checkerId,
      'taint_flow_php_ssrf_guard'
    )
    assert.strictEqual(
      packs[packs.findIndex((item: any) => item.checkerPackId === 'java-sdk-inner') + 1].checkerPackId,
      'taint-flow-php-ssrf-guard'
    )
    assert.ok(
      packs
        .filter((item: any) => item.checkerPackId !== 'taint-flow-php-ssrf-guard')
        .every((item: any) => !item.checkerIds.includes('taint_flow_php_ssrf_guard'))
    )
  })

  it('keeps the example sink set identical to the built-in fallback', function () {
    const rules = JSON.parse(
      fs.readFileSync(path.join(root, 'resource/example-rule-config/rule_config_php_ssrf_guard.json'), 'utf8')
    )
    assert.deepStrictEqual(rules[0].sinks.FuncCallTaintSink, PHP_SSRF_SINK_RULES)
  })

  it('uses the SSRF identity while loading its own configured sources', function () {
    const Config = require('../../src/config')
    const Checker = require('../../src/checker/taint/php/php-ssrf-guard-checker')
    const previous = Config.ruleConfigFile
    try {
      Config.ruleConfigFile = path.join(root, 'resource/example-rule-config/rule_config_php_ssrf_guard.json')
      const checker = new Checker({})
      assert.strictEqual(checker.getCheckerId(), 'taint_flow_php_ssrf_guard')
      assert.ok(checker.checkerRuleConfigContent.sources.TaintSource.some((source: any) => source.path === '_GET'))
    } finally {
      Config.ruleConfigFile = previous
    }
  })

  it('does not cap or leak proofs across more than fifty distinct sinks', function () {
    const code = Array.from(
      { length: 75 },
      (_, index) => `$url${index} = $_GET['url${index}']; file_get_contents($url${index});`
    ).join('\n')
    const findings = inspect(code)
    assert.strictEqual(findings.length, 75)
    assert.ok(findings.every((result) => !result.guarded))
  })

  for (const withRules of [false, true]) {
    describe(`full analyzer with ${withRules ? 'example rules' : 'built-in fallback'}`, function () {
      this.timeout(60000)
      let results: any[]
      const mode = withRules ? 'example' : 'fallback'
      const work = path.join(root, 'report', 'php-ssrf-integration', mode)
      // Loop reachability is an analyzer concern; the AST tests above cover stale loop proofs.
      const integrationUnsafe = unsafe.filter(([label]) => label !== 'stale parsed URL in a loop')

      before(function () {
        assert.ok(work.startsWith(path.join(root, 'report') + path.sep))
        fs.rmSync(work, { recursive: true, force: true })
        const input = path.join(work, 'input')
        const output = path.join(work, 'output')
        fs.mkdirSync(input, { recursive: true })
        destinations.forEach(([, code], index) => {
          fs.writeFileSync(path.join(input, `sink-${index}.php`), `<?php\n$url = $_GET['url'];\n${code}\n`)
        })
        safe.forEach(([, code], index) => {
          fs.writeFileSync(path.join(input, `safe-${index}.php`), `<?php\n$url = $_GET['url'];\n${code}\n`)
        })
        integrationUnsafe.forEach(([, code], index) => {
          fs.writeFileSync(path.join(input, `unsafe-${index}.php`), `<?php\n$url = $_GET['url'];\n${code}\n`)
        })
        fs.writeFileSync(
          path.join(input, 'uncapped.php'),
          `<?php\n$url = $_GET['url'];\n${Array.from({ length: 55 }, () => sink).join('\n')}\n`
        )
        fs.writeFileSync(
          path.join(input, 'interprocedural.php'),
          "<?php\nfunction fetch_remote($url) {\nfile_get_contents($url);\n}\nfetch_remote($_GET['url']);\n"
        )
        fs.writeFileSync(
          path.join(input, 'client-argument.php'),
          "<?php\nfunction fetch_client($client, $url) {\n$client->get($url);\n}\n$c = new \\GuzzleHttp\\Client();\nfetch_client($c, $_GET['url']);\n"
        )
        const args = [input, '--language', 'php', '--checkerPackIds', 'taint-flow-php-ssrf-guard', '--report', output]
        if (withRules)
          args.push('--ruleConfigFile', path.join(root, 'resource/example-rule-config/rule_config_php_ssrf_guard.json'))
        const script = `require('./src/interface/starter').execute(null, ${JSON.stringify(args)}).catch(error => { console.error(error); process.exitCode = 1; });`
        const run = spawnSync(process.execPath, ['-r', './node_modules/tsx/dist/cjs/index.cjs', '-e', script], {
          cwd: root,
          encoding: 'utf8',
          timeout: 55000,
          maxBuffer: 16 * 1024 * 1024,
        })
        fs.writeFileSync(path.join(work, 'engine.log'), `${run.stdout || ''}\n${run.stderr || ''}`)
        assert.ifError(run.error)
        assert.strictEqual(run.status, 0, run.stderr || run.stdout)
        assert.ok(
          !/Error occured in:taint_flow_php_ssrf_guard|Error occurred in CheckerManager/.test(run.stdout + run.stderr),
          run.stdout + run.stderr
        )
        const sarif = JSON.parse(fs.readFileSync(path.join(output, 'report.sarif'), 'utf8'))
        results = sarif.runs.flatMap((item: any) => item.results || [])
      })

      const inFile = (file: string): any[] =>
        results.filter((result) => path.basename(result.locations[0].physicalLocation.artifactLocation.uri) === file)
      destinations.forEach(([label], index) => {
        it(`reports tainted ${label} through the checker hooks`, function () {
          assert.strictEqual(inFile(`sink-${index}.php`).length, 1)
        })
      })
      it('suppresses every recognized safe fixture through the checker hooks', function () {
        assert.strictEqual(
          results.filter((result) =>
            path.basename(result.locations[0].physicalLocation.artifactLocation.uri).startsWith('safe-')
          ).length,
          0
        )
      })
      it('retains incomplete-guard fixtures through the checker hooks', function () {
        for (const [index, [label]] of integrationUnsafe.entries()) {
          assert.ok(inFile(`unsafe-${index}.php`).length >= 1, label)
        }
      })
      it('emits all 55 distinct tainted sinks without a checker finding cap', function () {
        assert.strictEqual(inFile('uncapped.php').length, 55)
      })
      it('preserves interprocedural source-to-sink findings', function () {
        assert.strictEqual(inFile('interprocedural.php').length, 1)
      })
      it('resolves an HTTP client passed through a function argument', function () {
        assert.strictEqual(inFile('client-argument.php').length, 1)
      })
      it('exports CWE-918 and real source/sink code-flow locations', function () {
        assert.ok(results.length > 75)
        for (const result of results) {
          assert.deepStrictEqual(result.sinkInfo.sinkAttribute, ['CWE-918'])
          const trace = result.codeFlows[0].threadFlows[0].locations
          assert.ok(trace.length >= 2)
          assert.ok(trace[0].location.physicalLocation.region.snippet.text.includes('SOURCE:'))
          assert.ok(trace[trace.length - 1].location.physicalLocation.region.snippet.text.includes('SINK:'))
        }
      })
    })
  }
})
