import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { before, after, describe, it } from 'mocha'
import { PhpXxeGuardIndex } from '../../src/checker/taint/php/php-xxe-guards'

const { Parser } = require('@ant-yasa/uast-parser-php')
const WORKSPACE = path.resolve(__dirname, '../..')
const CHECKER_ID = 'taint_flow_php_xxe_guard'
const RULE_CONFIG = path.join(WORKSPACE, 'resource/example-rule-config/rule_config_php_xxe_guard.json')

interface Case {
  name: string
  code: string
  safe: boolean
  sinks?: number
}

const reject = "if (stripos($xml, '<!DOCTYPE') !== false || stripos($xml, '<!ENTITY') !== false) { return; }"
const cases: Case[] = []
const add = (name: string, code: string, safe = false, sinks = 1): void => {
  cases.push({ name, code, safe, sinks })
}

const surfaces = [
  {
    name: 'DOM loadXML',
    parse: (flags: string) => `$dom = new DOMDocument(); $dom->loadXML($xml${flags ? `, ${flags}` : ''});`,
  },
  {
    name: 'DOM load',
    parse: (flags: string) => `$dom = new DOMDocument(); $dom->load($xml${flags ? `, ${flags}` : ''});`,
  },
  {
    name: 'simplexml string',
    parse: (flags: string) => `simplexml_load_string($xml${flags ? `, 'SimpleXMLElement', ${flags}` : ''});`,
  },
  {
    name: 'simplexml file',
    parse: (flags: string) => `simplexml_load_file($xml${flags ? `, 'SimpleXMLElement', ${flags}` : ''});`,
  },
  { name: 'SimpleXMLElement', parse: (flags: string) => `new SimpleXMLElement($xml${flags ? `, ${flags}` : ''});` },
  {
    name: 'XMLReader XML',
    parse: (flags: string) => `$reader = new XMLReader(); $reader->XML($xml${flags ? `, null, ${flags}` : ''});`,
  },
  {
    name: 'XMLReader open',
    parse: (flags: string) => `$reader = new XMLReader(); $reader->open($xml${flags ? `, null, ${flags}` : ''});`,
  },
]

for (const surface of surfaces) {
  add(`${surface.name}: missing hardening`, surface.parse(''))
  add(`${surface.name}: NONET`, surface.parse('LIBXML_NONET'), true)
  for (const flag of ['LIBXML_NOENT', 'LIBXML_DTDLOAD', 'LIBXML_DTDVALID', 'LIBXML_DTDATTR']) {
    add(`${surface.name}: ${flag} overrides NONET`, surface.parse(`LIBXML_NONET | ${flag}`))
    add(`${surface.name}: ${flag} overrides loader`, `libxml_disable_entity_loader(true); ${surface.parse(flag)}`)
  }
}

add('xml_parse: data argument is a sink', '$parser = xml_parser_create(); xml_parse($parser, $xml);')
add(
  'xml_parse: loader hardening policy',
  'libxml_disable_entity_loader(true); $parser = xml_parser_create(); xml_parse($parser, $xml);',
  true
)
add('xml_parse: rejection guard', `${reject} $parser = xml_parser_create(); xml_parse($parser, $xml);`, true)
add('legacy loader dominates', 'libxml_disable_entity_loader(true); simplexml_load_string($xml);', true)
add(
  'loader false revokes true',
  'libxml_disable_entity_loader(true); libxml_disable_entity_loader(false); simplexml_load_string($xml);'
)
add('late loader does not dominate', 'simplexml_load_string($xml); libxml_disable_entity_loader(true);')
add(
  'conditional loader is insufficient',
  'if ($condition) { libxml_disable_entity_loader(true); } simplexml_load_string($xml);'
)
add(
  'both branches harden',
  'if ($condition) { libxml_disable_entity_loader(true); } else { libxml_disable_entity_loader(true); } simplexml_load_string($xml);',
  true
)
add(
  'return excludes unsafe branch',
  'if ($condition) { return; } else { libxml_disable_entity_loader(true); } simplexml_load_string($xml);',
  true
)
add(
  'branch reset revokes loader',
  'libxml_disable_entity_loader(true); if ($condition) { libxml_disable_entity_loader(false); } simplexml_load_string($xml);'
)
add('unknown loader argument', 'libxml_disable_entity_loader($condition); simplexml_load_string($xml);')
add('null external loader policy', 'libxml_set_external_entity_loader(null); simplexml_load_string($xml);', true)
add(
  'custom external loader revokes null policy',
  'libxml_set_external_entity_loader(null); libxml_set_external_entity_loader($loader); simplexml_load_string($xml);'
)
add('late external loader', 'simplexml_load_string($xml); libxml_set_external_entity_loader(null);')
add(
  'null loader cannot override NOENT',
  'libxml_set_external_entity_loader(null); simplexml_load_string($xml, null, LIBXML_NOENT);'
)
add(
  'unknown helper can revoke loader',
  'libxml_disable_entity_loader(true); changeConfiguration(); simplexml_load_string($xml);'
)
add(
  'loader in sibling function does not dominate',
  'function harden() { libxml_disable_entity_loader(true); } simplexml_load_string($xml);'
)
add(
  'loader in outer scope does not prove callee state',
  'libxml_disable_entity_loader(true); function parseOther($xml) { simplexml_load_string($xml); }'
)
add(
  'short circuit loader does not dominate',
  '$condition && libxml_disable_entity_loader(true); simplexml_load_string($xml);'
)
add(
  'ternary loader does not dominate',
  '$condition ? libxml_disable_entity_loader(true) : null; simplexml_load_string($xml);'
)
add(
  'loop loader does not dominate exit',
  'while ($condition) { libxml_disable_entity_loader(true); } simplexml_load_string($xml);'
)
add(
  'loop reset invalidates prior hardening',
  'libxml_disable_entity_loader(true); while (true) { simplexml_load_string($xml); libxml_disable_entity_loader(false); }'
)
add(
  'finally reset invalidates prior hardening',
  'libxml_disable_entity_loader(true); try { noop(); } finally { libxml_disable_entity_loader(false); } simplexml_load_string($xml);'
)

for (const property of ['substituteEntities', 'resolveExternals']) {
  add(
    `DOM ${property} true overrides NONET`,
    `$dom = new DOMDocument(); $dom->${property} = true; $dom->loadXML($xml, LIBXML_NONET);`
  )
  add(
    `DOM ${property} true overrides loader`,
    `$dom = new DOMDocument(); $dom->${property} = true; libxml_disable_entity_loader(true); $dom->loadXML($xml);`
  )
  add(
    `DOM ${property} false permits NONET`,
    `$dom = new DOMDocument(); $dom->${property} = false; $dom->loadXML($xml, LIBXML_NONET);`,
    true
  )
  add(
    `DOM ${property} reset permits NONET`,
    `$dom = new DOMDocument(); $dom->${property} = true; $dom->${property} = false; $dom->loadXML($xml, LIBXML_NONET);`,
    true
  )
  add(
    `DOM ${property} conditional danger`,
    `$dom = new DOMDocument(); if ($condition) { $dom->${property} = true; } $dom->loadXML($xml, LIBXML_NONET);`
  )
  add(
    `DOM ${property} wrong receiver`,
    `$dom = new DOMDocument(); $other = new DOMDocument(); $other->${property} = true; $dom->loadXML($xml, LIBXML_NONET);`,
    true
  )
  add(
    `DOM ${property} alias carries danger`,
    `$dom = new DOMDocument(); $alias = $dom; $alias->${property} = true; $dom->loadXML($xml, LIBXML_NONET);`
  )
  add(
    `DOM ${property} reassignment resets object`,
    `$dom = new DOMDocument(); $dom->${property} = true; $dom = new DOMDocument(); $dom->loadXML($xml, LIBXML_NONET);`,
    true
  )
  add(
    `DOM ${property} late assignment`,
    `$dom = new DOMDocument(); $dom->loadXML($xml, LIBXML_NONET); $dom->${property} = true;`,
    true
  )
}

for (const property of ['SUBST_ENTITIES', 'LOADDTD', 'VALIDATE']) {
  add(
    `reader ${property} overrides NONET`,
    `$reader = new XMLReader(); $reader->setParserProperty(XMLReader::${property}, true); $reader->XML($xml, null, LIBXML_NONET);`
  )
  add(
    `reader ${property} after XML overrides NONET`,
    `$reader = new XMLReader(); $reader->XML($xml, null, LIBXML_NONET); $reader->setParserProperty(XMLReader::${property}, true);`
  )
  add(
    `reader ${property} disabled permits NONET`,
    `$reader = new XMLReader(); $reader->setParserProperty(XMLReader::${property}, false); $reader->XML($xml, null, LIBXML_NONET);`,
    true
  )
  add(
    `reader ${property} on another object`,
    `$reader = new XMLReader(); $other = new XMLReader(); $reader->XML($xml, null, LIBXML_NONET); $other->setParserProperty(XMLReader::${property}, true);`,
    true
  )
}

add('declaration guard rejects both tokens', `${reject} simplexml_load_string($xml);`, true)
add(
  'declaration guard throws',
  "if (stripos($xml, '<!DOCTYPE') !== false || stripos($xml, '<!ENTITY') !== false) { throw new Exception(); } simplexml_load_string($xml);",
  true
)
add(
  'declaration guard exits',
  "if (stripos($xml, '<!DOCTYPE') !== false || stripos($xml, '<!ENTITY') !== false) { exit; } simplexml_load_string($xml);",
  true
)
add(
  'declaration guard else branch',
  "if (stripos($xml, '<!DOCTYPE') !== false || stripos($xml, '<!ENTITY') !== false) { logMessage(); } else { simplexml_load_string($xml); }",
  true
)
add(
  'declaration guard positive safe branch',
  "if (stripos($xml, '<!DOCTYPE') === false && stripos($xml, '<!ENTITY') === false) { simplexml_load_string($xml); }",
  true
)
add(
  'sequential declaration rejection',
  "if (stripos($xml, '<!DOCTYPE') !== false) return; if (stripos($xml, '<!ENTITY') !== false) return; simplexml_load_string($xml);",
  true
)
add(
  'lowercase needles with stripos',
  "if (stripos($xml, '<!doctype') !== false || stripos($xml, '<!entity') !== false) return; simplexml_load_string($xml);",
  true
)
add('wrong input guard', `${reject.replace(/\$xml/g, '$other')} simplexml_load_string($xml);`)
add(
  'guard without terminating branch',
  "if (stripos($xml, '<!DOCTYPE') !== false || stripos($xml, '<!ENTITY') !== false) { logMessage(); } simplexml_load_string($xml);"
)
add(
  'conditional return does not reject on every path',
  "if (stripos($xml, '<!DOCTYPE') !== false || stripos($xml, '<!ENTITY') !== false) { if ($condition) return; } simplexml_load_string($xml);"
)
add('late declaration guard', `simplexml_load_string($xml); ${reject}`)
add('input reassignment invalidates guard', `${reject} $xml = $_POST['replacement']; simplexml_load_string($xml);`)
add('guard survives unrelated assignment', `${reject} $other = 1; simplexml_load_string($xml);`, true)
add('guard copied into a new value', `${reject} $copy = $xml; simplexml_load_string($copy);`, true)
add('ENTITY string removal is not hardening', "$xml = str_replace('<!ENTITY', '', $xml); simplexml_load_string($xml);")
add('case sensitive strpos is insufficient', `${reject.replace(/stripos/g, 'strpos')} simplexml_load_string($xml);`)
add(
  'truthy stripos misses position zero',
  "if (stripos($xml, '<!DOCTYPE') || stripos($xml, '<!ENTITY')) return; simplexml_load_string($xml);"
)
add('AND unsafe rejection misses either token', `${reject.replace(' || ', ' && ')} simplexml_load_string($xml);`)
add(
  'nonzero search offset is insufficient',
  `${reject.replace(/'<!DOCTYPE'\)/, "'<!DOCTYPE', 1)")} simplexml_load_string($xml);`
)
add(
  'partial declaration guard is insufficient',
  "if (stripos($xml, '<!DOCTYPE') !== false) return; simplexml_load_string($xml);"
)
add('guard cannot override explicit danger', `${reject} simplexml_load_string($xml, null, LIBXML_NOENT);`)
add('guard on filename does not inspect file contents', `${reject} simplexml_load_file($xml);`)
add('guard on DOM filename does not inspect file contents', `${reject} $dom = new DOMDocument(); $dom->load($xml);`)
add('guard on reader URI does not inspect contents', `${reject} XMLReader::open($xml);`)
add('guarded SimpleXMLElement URI is insufficient', `${reject} new SimpleXMLElement($xml, 0, true);`)

add('static reader XML is a sink', 'XMLReader::XML($xml);')
add('static reader open is a sink', 'XMLReader::open($xml);')
add('static reader NONET', 'XMLReader::XML($xml, null, LIBXML_NONET);', true)
add(
  'static returned reader property',
  '$reader = XMLReader::XML($xml, null, LIBXML_NONET); $reader->setParserProperty(XMLReader::SUBST_ENTITIES, true);'
)
add('flags variable with NONET', '$flags = LIBXML_NONET; simplexml_load_string($xml, null, $flags);', true)
add('flags variable with danger', '$flags = LIBXML_NONET | LIBXML_NOENT; simplexml_load_string($xml, null, $flags);')
add(
  'flags compound OR enables danger',
  '$flags = LIBXML_NONET; $flags |= LIBXML_NOENT; simplexml_load_string($xml, null, $flags);'
)
add(
  'flags AND removes danger',
  '$flags = LIBXML_NONET | LIBXML_NOENT; $flags &= ~LIBXML_NOENT; simplexml_load_string($xml, null, $flags);',
  true
)
add(
  'conditional flags may enable danger',
  '$flags = LIBXML_NONET; if ($condition) { $flags |= LIBXML_NOENT; } simplexml_load_string($xml, null, $flags);'
)
add(
  'unknown flags prevent loader suppression',
  'libxml_disable_entity_loader(true); simplexml_load_string($xml, null, $flags);'
)
add('unknown flags combined with NONET', 'simplexml_load_string($xml, null, LIBXML_NONET | $flags);')
add('numeric NONET', 'simplexml_load_string($xml, null, 2048);', true)
add('numeric danger plus NONET', 'simplexml_load_string($xml, null, 2050);')
add(
  'benign formatting flags with NONET',
  'simplexml_load_string($xml, null, LIBXML_NONET | LIBXML_NOBLANKS | LIBXML_NOCDATA);',
  true
)
add(
  'NOENT passed as class name is not an options flag',
  'libxml_disable_entity_loader(true); simplexml_load_string($xml, LIBXML_NOENT);',
  true
)
add('global qualified function names', '\\simplexml_load_string($xml, null, LIBXML_NONET);', true)
add('PHP function case insensitivity', 'SIMPLEXML_LOAD_STRING($xml, null, LIBXML_NONET);', true)
add('PHP constant case sensitivity', 'simplexml_load_string($xml, null, libxml_nonet);')
add('global qualified constructor', 'new \\SimpleXMLElement($xml, LIBXML_NONET);', true)
add('imported DOM alias', 'use DOMDocument as Doc; $dom = new Doc(); $dom->loadXML($xml, LIBXML_NONET);', true)
add('named arguments retain options position', 'simplexml_load_string(options: LIBXML_NONET, data: $xml);', true)
add('named arguments retain dangerous options', 'simplexml_load_string(options: LIBXML_NOENT, data: $xml);')
add('unrelated DOM-like method is not a sink', '$other = new CustomParser(); $other->loadXML($xml);', false, 0)
add('comment is not a hardening call', '// libxml_disable_entity_loader(true);\nsimplexml_load_string($xml);')
add('string is not a hardening call', "$text = 'libxml_disable_entity_loader(true)'; simplexml_load_string($xml);")
add(
  'unknown helper preserves DOM load sink recognition',
  '$dom = new DOMDocument(); mutateParser($dom); $dom->load($xml, LIBXML_NONET);'
)
add('unknown helper invalidates an input rejection', `${reject} mutateInput($xml); simplexml_load_string($xml);`)
add(
  'custom constructor can revoke loader hardening',
  'libxml_disable_entity_loader(true); new CustomConfiguration(); simplexml_load_string($xml);'
)
add(
  'unknown false reader property cannot clear known danger',
  '$reader = new XMLReader(); $reader->setParserProperty(XMLReader::SUBST_ENTITIES, true); $reader->setParserProperty($property, false); $reader->XML($xml, null, LIBXML_NONET);'
)
add(
  'ambiguous alias reset does not clear both DOM objects',
  '$dom = new DOMDocument(); $other = new DOMDocument(); $dom->substituteEntities = true; if ($condition) { $alias = $dom; } else { $alias = $other; } $alias->substituteEntities = false; $dom->loadXML($xml, LIBXML_NONET);'
)
add('fully qualified LIBXML constant', 'simplexml_load_string($xml, null, \\LIBXML_NONET);', true)
add(
  'dynamic array write invalidates declaration rejection',
  "if (stripos($_POST['xml'], '<!DOCTYPE') !== false || stripos($_POST['xml'], '<!ENTITY') !== false) return; $_POST[$key] = $xml; simplexml_load_string($_POST['xml']);"
)

describe('PHP XXE guard checker', function () {
  let parser: any
  before(async function () {
    parser = new Parser()
    await parser.init()
  })

  describe('real PHP parser guard proofs', function () {
    for (const testCase of cases) {
      it(testCase.name, function () {
        const ast = parser.parse(`<?php\n${testCase.code}`, { sourcefile: 'guard-case.php' })
        const assessments = [...new PhpXxeGuardIndex(ast).assessments.values()]
        assert.strictEqual(assessments.length, testCase.sinks, 'sink coverage')
        for (const assessment of assessments)
          assert.strictEqual(assessment.suppressed, testCase.safe, assessment.reasons.join('; '))
      })
    }

    it('keeps distinct parsing calls ordered around a loader reset', function () {
      const ast = parser.parse(
        '<?php libxml_disable_entity_loader(true); simplexml_load_string($xml); libxml_disable_entity_loader(false); simplexml_load_string($xml);'
      )
      assert.deepStrictEqual(
        [...new PhpXxeGuardIndex(ast).assessments.values()].map((item) => item.suppressed),
        [true, false]
      )
    })

    it('does not impose a finding or AST node cap', function () {
      const ast = parser.parse(`<?php ${'simplexml_load_string($xml);'.repeat(150)}`)
      assert.strictEqual(new PhpXxeGuardIndex(ast).assessments.size, 150)
    })

    it('accepts parent annotations without traversing cycles', function () {
      const ast = parser.parse('<?php simplexml_load_string($xml);')
      ast.body[0].parent = ast
      ast.body[0].expression.parent = ast.body[0]
      assert.strictEqual(new PhpXxeGuardIndex(ast).assessments.size, 1)
    })
  })

  describe('opt-in configuration', function () {
    it('registers immediately after the required gRPC anchor', function () {
      const config = JSON.parse(fs.readFileSync(path.join(WORKSPACE, 'resource/checker/checker-config.json'), 'utf8'))
      const anchor = config.findIndex((entry: any) => entry.checkerId === 'gRpc-entryPoint-collect-checker')
      assert.strictEqual(config[anchor + 1].checkerId, CHECKER_ID)
    })

    it('stays outside every default checker pack', function () {
      const packs = fs.readFileSync(path.join(WORKSPACE, 'resource/checker/checker-pack-config.json'), 'utf8')
      assert.ok(!packs.includes(CHECKER_ID))
    })

    it('ships all eight input selectors in the example rule configuration', function () {
      const config = JSON.parse(fs.readFileSync(RULE_CONFIG, 'utf8'))
      assert.deepStrictEqual(config[0].checkerIds, [CHECKER_ID])
      const sinks = config[0].sinks.FuncCallTaintSink
      assert.strictEqual(sinks.length, 8)
      assert.deepStrictEqual(sinks.find((sink: any) => sink.fsig === 'xml_parse').args, ['1'])
    })
  })

  describe('real analyzer CLI and SARIF', function () {
    this.timeout(180000)
    let temporaryRoot: string
    const reports = new Map<string, any>()
    const integrationCases = cases.filter(
      (item) => item.sinks === 1 && !item.code.includes('function ') && !item.code.startsWith('use ')
    )
    integrationCases.push(
      {
        name: 'taint crosses a user function call',
        code: 'function parseXxeInput($data) { simplexml_load_string($data); } parseXxeInput($xml);',
        safe: false,
      },
      {
        name: 'hardening inside a called function',
        code: 'function parseXxeHardened($data) { libxml_disable_entity_loader(true); simplexml_load_string($data); } parseXxeHardened($xml);',
        safe: true,
      },
      {
        name: 'taint propagates through string concatenation',
        code: '$combined = "<wrapper>" . $xml; simplexml_load_string($combined);',
        safe: false,
      }
    )

    before(function () {
      const reportRoot = path.join(WORKSPACE, 'report')
      fs.mkdirSync(reportRoot, { recursive: true })
      temporaryRoot = fs.mkdtempSync(path.join(reportRoot, 'php-xxe-guard-'))
      const input = path.join(temporaryRoot, 'input')
      fs.mkdirSync(input)
      integrationCases.forEach((testCase, index) => {
        fs.writeFileSync(path.join(input, `case_${index}.php`), `<?php\n$xml = $_POST['xml'];\n${testCase.code}\n`)
      })
      fs.writeFileSync(path.join(input, 'untainted.php'), "<?php simplexml_load_string('<root/>');")
      fs.writeFileSync(
        path.join(input, 'wrong_argument.php'),
        '<?php $parser = $_POST["parser"]; xml_parse($parser, "<root/>");'
      )
      for (const mode of ['fallback', 'example']) {
        const output = path.join(temporaryRoot, mode)
        const args = [
          '--require',
          'tsx/cjs',
          path.join(WORKSPACE, 'src/main.ts'),
          input,
          '--language',
          'php',
          '--checkerIds',
          CHECKER_ID,
          '--report',
          output,
          '--workerCount',
          '1',
        ]
        if (mode === 'example') args.push('--ruleConfigFile', RULE_CONFIG)
        const result = spawnSync(process.execPath, args, {
          cwd: WORKSPACE,
          encoding: 'utf8',
          timeout: 150000,
          maxBuffer: 16 * 1024 * 1024,
        })
        assert.ifError(result.error)
        assert.strictEqual(result.status, 0, `${mode}: ${result.stdout}\n${result.stderr}`)
        const reportPath = path.join(output, 'report.sarif')
        assert.ok(fs.existsSync(reportPath), `${mode}: missing SARIF\n${result.stdout}\n${result.stderr}`)
        reports.set(mode, {
          sarif: JSON.parse(fs.readFileSync(reportPath, 'utf8')),
          summary: JSON.parse(fs.readFileSync(path.join(output, 'scan_summary.json'), 'utf8')),
        })
      }
    })

    after(function () {
      if (!temporaryRoot) return
      const resolved = path.resolve(temporaryRoot)
      assert.ok(resolved.startsWith(path.join(WORKSPACE, 'report') + path.sep))
      fs.rmSync(resolved, { recursive: true, force: true })
    })

    for (const mode of ['fallback', 'example']) {
      it(`${mode}: emits valid SARIF with CWE-611 and a source-to-sink flow`, function () {
        const { sarif, summary } = reports.get(mode)
        assert.strictEqual(sarif.version, '2.1.0')
        assert.ok(summary.fileCount >= integrationCases.length)
        assert.ok(summary.markedSourceCount > 0)
        const results = sarif.runs.flatMap((run: any) => run.results)
        assert.ok(results.length > 100, 'findings must not be capped at 100')
        assert.ok(summary.matchedSinkCount >= results.length)
        for (const result of results) {
          assert.ok(result.message.text.includes('CWE-611'))
          assert.ok(result.sinkInfo.sinkAttribute.includes('CWE-611'))
          assert.ok(result.locations[0].physicalLocation.region.startLine >= 3)
          const flow = result.codeFlows[0].threadFlows[0].locations
          assert.ok(flow.length >= 2)
          assert.ok(flow[0].location.physicalLocation.region.snippet.text.includes('SOURCE:'))
          assert.ok(flow[flow.length - 1].location.physicalLocation.region.snippet.text.includes('SINK:'))
        }
      })

      for (const [index, testCase] of integrationCases.entries()) {
        it(`${mode}: ${testCase.name}`, function () {
          const results = reports.get(mode).sarif.runs.flatMap((run: any) => run.results)
          const found = results.some((result: any) =>
            result.locations.some((location: any) =>
              String(location.physicalLocation.artifactLocation.uri).replace(/\\/g, '/').endsWith(`/case_${index}.php`)
            )
          )
          assert.strictEqual(found, !testCase.safe, testCase.name)
        })
      }

      it(`${mode}: does not report untainted XML or a tainted xml_parse parser handle`, function () {
        const results = reports.get(mode).sarif.runs.flatMap((run: any) => run.results)
        assert.ok(
          !results.some((result: any) =>
            /(?:untainted|wrong_argument)\.php$/.test(result.locations[0].physicalLocation.artifactLocation.uri)
          )
        )
      })
    }

    it('fallback and example rules produce the same findings', function () {
      const locations = (mode: string): string[] =>
        reports
          .get(mode)
          .sarif.runs.flatMap((run: any) => run.results)
          .map((result: any) => {
            const location = result.locations[0].physicalLocation
            return `${location.artifactLocation.uri}:${location.region.startLine}`
          })
          .sort()
      assert.deepStrictEqual(locations('fallback'), locations('example'))
    })
  })
})
