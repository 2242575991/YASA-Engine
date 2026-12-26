import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { after, before, describe, it } from 'mocha'
import type { CallInfo } from '../../src/engine/analyzer/common/call-args'
import {
  builtinJndiLdapRule,
  isStrictJndiNamePattern,
  javaGuardName,
  safeJndiLdapArguments,
  type JavaGuardNode,
  type JndiLdapSinkFamily,
} from '../../src/checker/taint/java/java-jndi-ldap-guards'

const { Parser, LanguageType } = require('@ant-yasa/uast-parser-java-js')
const AstUtil = require('../../src/util/ast-util')
const Checker = require('../../src/checker/taint/java/java-jndi-ldap-guard-checker')
const Rules = require('../../src/checker/common/rules-basic-handler')
const Config = require('../../src/config')
const { ObjectValue } = require('../../src/engine/analyzer/common/value/object')
const SourceLine = require('../../src/engine/analyzer/common/source-line')
const parser = new Parser()
const projectRoot = path.resolve(__dirname, '../..')
const imports = `
import java.util.Set;
import java.util.regex.Pattern;
import javax.naming.ldap.Rdn;
import org.springframework.ldap.support.LdapEncoder;
import org.springframework.ldap.support.LdapNameBuilder;
import org.springframework.ldap.query.LdapQueryBuilder;
import org.owasp.esapi.ESAPI;
`

function allNodes(root: JavaGuardNode): JavaGuardNode[] {
  const result: JavaGuardNode[] = []
  const pending = [root]
  const seen = new Set<JavaGuardNode>()
  while (pending.length) {
    const node = pending.pop()!
    if (seen.has(node)) continue
    seen.add(node)
    result.push(node)
    for (const [key, value] of Object.entries(node)) {
      if (['parent', 'loc', '_meta'].includes(key)) continue
      for (const item of Array.isArray(value) ? value : [value]) {
        if (item && typeof item === 'object' && item.type) pending.push(item)
      }
    }
  }
  return result
}

function fixture(
  body: string,
  fields = '',
  parameters = 'String name, String other'
): { root: JavaGuardNode; calls: JavaGuardNode[]; source: string } {
  const source = `${imports} class Demo { ${fields} void run(${parameters}) { ${body} } }`
  const sourcefile = path.join(projectRoot, 'report', 'JndiLdapGuardFixture.java')
  SourceLine.storeCode(sourcefile, source)
  const root = parser.parse(source, {
    language: LanguageType.LANG_JAVA,
    sourcefile,
  }) as JavaGuardNode
  AstUtil.annotateAST(root)
  const calls = allNodes(root).filter(
    (node) =>
      node.type === 'CallExpression' &&
      ['lookup', 'search', 'authenticate', 'setDataSourceName'].includes(javaGuardName(node.callee?.property))
  )
  return { root, calls: calls.reverse(), source }
}

function safe(body: string, family: JndiLdapSinkFamily = 'jndi', fields = '', parameters?: string): Set<number> {
  const { calls, source } = fixture(body, fields, parameters)
  assert.ok(calls.length, 'fixture must contain a sink')
  return safeJndiLdapArguments(calls[calls.length - 1], family, undefined, source)
}

function tainted(name: string): any {
  const value = new ObjectValue('', { sid: name, qid: name })
  value.taint.addTag('JAVA_INPUT')
  value.taint.addTraceToTag('JAVA_INPUT', { tag: 'SOURCE: ', file: 'Source.java', line: 1 })
  value.taint.markSource()
  return value
}

/** Use the real sink matcher and taint walker; isolate trace presentation from these focused hook tests. */
function invoke(body: string, calleeType: string, taintedPositions: number[], fields = '') {
  const { root, calls } = fixture(body, fields)
  const findings: any[] = []
  const checker = new Checker({ newFinding: (finding: unknown) => findings.push(finding) })
  checker.buildTaintFinding = (
    type: string,
    desc: string,
    node: unknown,
    nd: unknown,
    fclos: unknown,
    kind: string,
    ruleName: string
  ) => ({ type, desc, node, nd, fclos, kind, ruleName })
  const inputs: CallInfo[] = []
  for (const call of calls) {
    const callInfo: CallInfo = {
      callArgs: {
        args: (call.arguments ?? []).map((node, index) => ({
          index,
          node: node as any,
          kind: 'positional',
          value: taintedPositions.includes(index)
            ? tainted(`arg${index}`)
            : new ObjectValue('', { sid: `constant${index}` }),
        })),
      },
    }
    const fclos = {
      vtype: 'symbol',
      object: { rtype: { type: 'Identifier', name: calleeType } },
      property: call.callee?.property,
    }
    inputs.push(callInfo)
    checker.checkByNameAndClassMatch(
      call,
      fclos,
      callInfo,
      { ast: { node: root } },
      { callstack: [], callsites: [] },
      {},
      {}
    )
  }
  return { findings, checker, inputs }
}

describe('Java JNDI/LDAP guard checker', function () {
  let previousRuleConfig: string
  let previousReady: boolean
  before(() => {
    previousRuleConfig = Config.ruleConfigFile
    previousReady = Rules.getPreprocessReady()
    Config.ruleConfigFile = ''
    Rules.setPreprocessReady(false)
  })
  after(() => {
    Config.ruleConfigFile = previousRuleConfig
    Rules.setPreprocessReady(previousReady)
  })

  const acceptedPatterns = ['^[a-zA-Z0-9_/-]+$', '^[A-Za-z0-9_-]+$', '^[A-Z0-9_/]+$', '^[a-z]+$', '^[a-zA-Z0-9_/-]+\\z']
  for (const pattern of acceptedPatterns)
    it(`accepts local-name alphabet ${pattern}`, () => assert.strictEqual(isStrictJndiNamePattern(pattern), true))
  const rejectedPatterns = [
    '[a-z]+',
    '^[a-z]+',
    '[a-z]+$',
    '^.*$',
    '^[a-z.:]+$',
    '^[a-zA-Z0-9_./-]+$',
    '^[a-zA-Z0-9_:/-]+$',
    '^[^:]+$',
    '^[a-z]+$|.*',
    '^[a-z]*$',
    '^[A-z]+$',
    '^[a-z_-/]+$',
    '(?i)^[a-z]+$',
  ]
  for (const pattern of rejectedPatterns)
    it(`rejects incomplete or broad alphabet ${pattern}`, () =>
      assert.strictEqual(isStrictJndiNamePattern(pattern), false))

  const validJndi: Array<[string, string, string?]> = [
    ['rejecting return', 'if (!name.matches("^[a-zA-Z0-9_/-]+$")) return; ctx.lookup("java:comp/env/" + name);'],
    [
      'rejecting throw',
      'if (!name.matches("^[a-zA-Z0-9_/-]+$")) throw new IllegalArgumentException(); ctx.lookup("java:comp/env/" + name);',
    ],
    ['positive branch', 'if (name.matches("^[a-zA-Z0-9_/-]+$")) { ctx.lookup("java:comp/env/" + name); }'],
    [
      'negative else branch',
      'if (!name.matches("^[a-zA-Z0-9_/-]+$")) log(); else ctx.lookup("java:comp/env/" + name);',
    ],
    [
      'Pattern.matches',
      'if (!Pattern.matches("^[A-Za-z0-9_/-]+$", name)) return; ctx.lookup("java:comp/env/" + name);',
    ],
    [
      'compiled Pattern',
      'if (!Pattern.compile("^[A-Za-z0-9_/-]+$").matcher(name).matches()) return; ctx.lookup("java:comp/env/" + name);',
    ],
    [
      'inline immutable allowlist',
      'if (!Set.of("jdbc/main", "jms/queue").contains(name)) return; ctx.lookup("java:comp/env/" + name);',
    ],
    [
      'constant immutable allowlist',
      'if (!ALLOWED_NAMES.contains(name)) return; ctx.lookup("java:comp/env/" + name);',
      'static final Set<String> ALLOWED_NAMES = Set.of("jdbc/main", "jms/queue");',
    ],
    [
      'validated local alias of lookup expression',
      'if (!name.matches("^[a-zA-Z0-9_/-]+$")) return; String local = "java:comp/env/" + name; ctx.lookup(local);',
    ],
    [
      'conjunctive positive branch',
      'if (name.matches("^[a-zA-Z0-9_/-]+$") && other != null) ctx.lookup("java:comp/env/" + name);',
    ],
    [
      'disjunctive rejection',
      'if (!name.matches("^[a-zA-Z0-9_/-]+$") || other == null) return; ctx.lookup("java:comp/env/" + name);',
    ],
  ]
  for (const [name, body, fields] of validJndi)
    it(`suppresses local JNDI lookup with ${name}`, () => assert.strictEqual(safe(body, 'jndi', fields).has(0), true))

  const invalidJndi: Array<[string, string, string?]> = [
    ['raw lookup', 'ctx.lookup(name);'],
    ['remote prefix', 'if (!name.matches("^[a-zA-Z0-9_/-]+$")) return; ctx.lookup("ldap://" + name);'],
    ['dynamic prefix', 'if (!name.matches("^[a-zA-Z0-9_/-]+$")) return; ctx.lookup(other + name);'],
    ['raw name despite validation', 'if (!name.matches("^[a-zA-Z0-9_/-]+$")) return; ctx.lookup(name);'],
    ['unguarded local prefix', 'ctx.lookup("java:comp/env/" + name);'],
    ['incomplete replacement', 'name = name.replace("(", ""); ctx.lookup("java:comp/env/" + name);'],
    ['scheme startsWith', 'if (!name.startsWith("java:")) return; ctx.lookup(name);'],
    [
      'non-terminating validation',
      'if (!name.matches("^[a-zA-Z0-9_/-]+$")) log(); ctx.lookup("java:comp/env/" + name);',
    ],
    ['late validation', 'ctx.lookup("java:comp/env/" + name); if (!name.matches("^[a-zA-Z0-9_/-]+$")) return;'],
    ['wrong variable', 'if (!other.matches("^[a-zA-Z0-9_/-]+$")) return; ctx.lookup("java:comp/env/" + name);'],
    ['unanchored validation', 'if (!name.matches("[a-zA-Z0-9_/-]+")) return; ctx.lookup("java:comp/env/" + name);'],
    ['dot alphabet', 'if (!name.matches("^[a-zA-Z0-9_./-]+$")) return; ctx.lookup("java:comp/env/" + name);'],
    ['colon alphabet', 'if (!name.matches("^[a-zA-Z0-9_:/-]+$")) return; ctx.lookup("java:comp/env/" + name);'],
    [
      'reassigned value',
      'if (!name.matches("^[a-zA-Z0-9_/-]+$")) return; name = other; ctx.lookup("java:comp/env/" + name);',
    ],
    [
      'assignment inside sink',
      'if (!name.matches("^[a-zA-Z0-9_/-]+$")) return; ctx.lookup("java:comp/env/" + (name = other));',
    ],
    [
      'validation on one path',
      'if (other != null) { if (!name.matches("^[a-zA-Z0-9_/-]+$")) return; } ctx.lookup("java:comp/env/" + name);',
    ],
    [
      'caught rejection',
      'try { if (!name.matches("^[a-zA-Z0-9_/-]+$")) throw new IllegalArgumentException(); } catch (Exception e) { log(); } ctx.lookup("java:comp/env/" + name);',
    ],
    [
      'disjunctive acceptance',
      'if (name.matches("^[a-zA-Z0-9_/-]+$") || other != null) ctx.lookup("java:comp/env/" + name);',
    ],
    ['ignored allowlist result', 'Set.of("jdbc/main").contains(name); ctx.lookup("java:comp/env/" + name);'],
    [
      'remote allowlist element',
      'if (!Set.of("ldap://server").contains(name)) return; ctx.lookup("java:comp/env/" + name);',
    ],
    ['dot allowlist element', 'if (!Set.of("../main").contains(name)) return; ctx.lookup("java:comp/env/" + name);'],
    ['dynamic allowlist', 'if (!Set.of(other).contains(name)) return; ctx.lookup("java:comp/env/" + name);'],
    ['unknown allowlist', 'if (!ALLOWED_NAMES.contains(name)) return; ctx.lookup("java:comp/env/" + name);'],
    [
      'reassigned allowlist field',
      'if (!ALLOWED_NAMES.contains(name)) return; ctx.lookup("java:comp/env/" + name);',
      'static Set<String> ALLOWED_NAMES = Set.of("jdbc/main"); void reset() { ALLOWED_NAMES = values(); }',
    ],
    [
      'shadowed allowlist',
      'Set<String> ALLOWED_NAMES = values(); if (!ALLOWED_NAMES.contains(name)) return; ctx.lookup("java:comp/env/" + name);',
      'static final Set<String> ALLOWED_NAMES = Set.of("jdbc/main");',
    ],
    [
      'shadowed Set factory',
      'Object Set = unknown(); if (!Set.of("jdbc/main").contains(name)) return; ctx.lookup("java:comp/env/" + name);',
    ],
    [
      'extra unvalidated suffix',
      'if (!name.matches("^[a-zA-Z0-9_/-]+$")) return; ctx.lookup("java:comp/env/" + name + other);',
    ],
    [
      'JdbcRowSet name',
      'if (!name.matches("^[a-zA-Z0-9_/-]+$")) return; rowset.setDataSourceName("java:comp/env/" + name);',
    ],
  ]
  for (const [name, body, fields] of invalidJndi)
    it(`retains JNDI finding for ${name}`, () => assert.strictEqual(safe(body, 'jndi', fields).has(0), false))

  for (const [name, body] of [
    [
      'assignment in acceptance condition',
      'if (name.matches("^[a-zA-Z0-9_/-]+$") && (name = other) != null) ctx.lookup("java:comp/env/" + name);',
    ],
    [
      'assignment in rejection condition',
      'if (!name.matches("^[a-zA-Z0-9_/-]+$") || (name = other) == null) return; ctx.lookup("java:comp/env/" + name);',
    ],
    [
      'assignment on the continuing branch',
      'if (!name.matches("^[a-zA-Z0-9_/-]+$")) return; else name = other; ctx.lookup("java:comp/env/" + name);',
    ],
  ])
    it(`retains JNDI finding for ${name}`, () => assert.strictEqual(safe(body).has(0), false))

  for (const [name, fields] of [
    ['non-final field', 'static Set<String> ALLOWED_NAMES = Set.of("jdbc/main");'],
    ['instance field', 'final Set<String> ALLOWED_NAMES = Set.of("jdbc/main");'],
    ['modifier words in comments', '/* static final */ Set<String> ALLOWED_NAMES = Set.of("jdbc/main");'],
    ['modifier words in a string', 'String label = "static final"; Set<String> ALLOWED_NAMES = Set.of("jdbc/main");'],
  ])
    it(`rejects an allowlist backed by a ${name}`, () =>
      assert.strictEqual(
        safe('if (!ALLOWED_NAMES.contains(name)) return; ctx.lookup("java:comp/env/" + name);', 'jndi', fields).has(0),
        false
      ))

  it('recognizes static-final field modifiers split over lines', () => {
    assert.strictEqual(
      safe(
        'if (!ALLOWED_NAMES.contains(name)) return; ctx.lookup("java:comp/env/" + name);',
        'jndi',
        'private static\n final Set<String> ALLOWED_NAMES = Set.of("jdbc/main");'
      ).has(0),
      true
    )
  })

  const safeLdapCases: Array<[string, string, JndiLdapSinkFamily, number]> = [
    [
      'Spring filter encoder',
      'ctx.search("dc=example", "(uid=" + LdapEncoder.filterEncode(name) + ")", ctls);',
      'ldap-context',
      1,
    ],
    [
      'fully qualified filter encoder',
      'ctx.search("dc=example", org.springframework.ldap.support.LdapEncoder.filterEncode(name), ctls);',
      'ldap-context',
      1,
    ],
    [
      'Spring DN encoder',
      'ctx.search("uid=" + LdapEncoder.nameEncode(name), "(objectClass=*)", ctls);',
      'ldap-context',
      0,
    ],
    ['ESAPI filter encoder', 'ctx.search("dc=example", ESAPI.encoder().encodeForLDAP(name), ctls);', 'ldap-context', 1],
    ['ESAPI DN encoder', 'ctx.search(ESAPI.encoder().encodeForDN(name), "(objectClass=*)", ctls);', 'ldap-context', 0],
    ['Rdn value encoder', 'ctx.search("uid=" + Rdn.escapeValue(name), "(objectClass=*)", ctls);', 'ldap-context', 0],
    [
      'escaped local variable',
      'String encoded = LdapEncoder.filterEncode(name); ctx.search("dc=example", encoded, ctls);',
      'ldap-context',
      1,
    ],
    ['parameter array literal', 'ctx.search("dc=example", "(uid={0})", new Object[]{name}, ctls);', 'ldap-context', 2],
    [
      'parameter array local',
      'Object[] args = new Object[]{name}; ctx.search("dc=example", "(uid={0})", args, ctls);',
      'ldap-context',
      2,
    ],
    [
      'multiple filter parameters',
      'ctx.search("dc=example", "(&(uid={0})(mail={1}))", new Object[]{name, other}, ctls);',
      'ldap-context',
      2,
    ],
    [
      'NameBuilder attributes',
      'ctx.search(LdapNameBuilder.newInstance("dc=example").add("uid", name).build(), "(objectClass=*)", ctls);',
      'ldap-context',
      0,
    ],
    [
      'query builder equality',
      'template.search(LdapQueryBuilder.query().where("uid").is(name), mapper);',
      'ldap-template',
      0,
    ],
    [
      'query builder static base',
      'template.search(LdapQueryBuilder.query().base("dc=example").where("uid").is(name), mapper);',
      'ldap-template',
      0,
    ],
    [
      'query builder conjunction',
      'template.search(LdapQueryBuilder.query().where("uid").is(name).and("mail").is(other), mapper);',
      'ldap-template',
      0,
    ],
    [
      'authentication filter',
      'template.authenticate("dc=example", LdapEncoder.filterEncode(name), password);',
      'ldap-template',
      1,
    ],
  ]
  for (const [name, body, family, position] of safeLdapCases)
    it(`suppresses LDAP argument with ${name}`, () => assert.strictEqual(safe(body, family).has(position), true))

  it('recognizes a NameBuilder result converted to a string', () => {
    assert.strictEqual(
      safe(
        'ctx.search(LdapNameBuilder.newInstance().add("uid", name).build().toString(), "(objectClass=*)", ctls);',
        'ldap-context'
      ).has(0),
      true
    )
  })

  const unsafeLdapCases: Array<[string, string, JndiLdapSinkFamily, number]> = [
    ['raw filter', 'ctx.search("dc=example", name, ctls);', 'ldap-context', 1],
    ['raw DN', 'ctx.search(name, "(objectClass=*)", ctls);', 'ldap-context', 0],
    ['incomplete filter replacement', 'ctx.search("dc=example", name.replace("(", ""), ctls);', 'ldap-context', 1],
    ['DN encoder used in filter', 'ctx.search("dc=example", LdapEncoder.nameEncode(name), ctls);', 'ldap-context', 1],
    [
      'filter encoder used in DN',
      'ctx.search(LdapEncoder.filterEncode(name), "(objectClass=*)", ctls);',
      'ldap-context',
      0,
    ],
    ['Rdn used in filter', 'ctx.search("dc=example", Rdn.escapeValue(name), ctls);', 'ldap-context', 1],
    [
      'ESAPI DN used in filter',
      'ctx.search("dc=example", ESAPI.encoder().encodeForDN(name), ctls);',
      'ldap-context',
      1,
    ],
    [
      'unescaped concatenation leaf',
      'ctx.search("dc=example", LdapEncoder.filterEncode(name) + other, ctls);',
      'ldap-context',
      1,
    ],
    ['unrelated encoder', 'ctx.search("dc=example", encoder.encodeForLDAP(name), ctls);', 'ldap-context', 1],
    [
      'shadowed encoder',
      'Object LdapEncoder = unknown(); ctx.search("dc=example", LdapEncoder.filterEncode(name), ctls);',
      'ldap-context',
      1,
    ],
    [
      'shadowed ESAPI',
      'Object ESAPI = unknown(); ctx.search("dc=example", ESAPI.encoder().encodeForLDAP(name), ctls);',
      'ldap-context',
      1,
    ],
    [
      'overwritten escaped alias',
      'String encoded = LdapEncoder.filterEncode(name); encoded = other; ctx.search("dc=example", encoded, ctls);',
      'ldap-context',
      1,
    ],
    [
      'dynamic parameterized filter',
      'ctx.search("dc=example", name + "{0}", new Object[]{other}, ctls);',
      'ldap-context',
      2,
    ],
    [
      'missing parameter placeholder',
      'ctx.search("dc=example", "(objectClass=*)", new Object[]{name}, ctls);',
      'ldap-context',
      2,
    ],
    ['non-array parameter value', 'ctx.search("dc=example", "(uid={0})", name, ctls);', 'ldap-context', 2],
    ['wrong search overload', 'ctx.search("(uid={0})", new Object[]{name}, ctls);', 'ldap-context', 1],
    [
      'Spring overload differs from DirContext',
      'template.search("dc=example", "(uid={0})", new Object[]{name}, ctls);',
      'ldap-template',
      2,
    ],
    [
      'NameBuilder raw DN overload',
      'ctx.search(LdapNameBuilder.newInstance().add(name).build(), "(objectClass=*)", ctls);',
      'ldap-context',
      0,
    ],
    [
      'NameBuilder dynamic base',
      'ctx.search(LdapNameBuilder.newInstance(name).add("uid", other).build(), "(objectClass=*)", ctls);',
      'ldap-context',
      0,
    ],
    [
      'query builder dynamic attribute',
      'template.search(LdapQueryBuilder.query().where(name).is(other), mapper);',
      'ldap-template',
      0,
    ],
    ['query builder raw filter', 'template.search(LdapQueryBuilder.query().filter(name), mapper);', 'ldap-template', 0],
    [
      'query builder dynamic base',
      'template.search(LdapQueryBuilder.query().base(name).where("uid").is(other), mapper);',
      'ldap-template',
      0,
    ],
  ]
  for (const [name, body, family, position] of unsafeLdapCases)
    it(`retains LDAP finding for ${name}`, () => assert.strictEqual(safe(body, family).has(position), false))

  for (const rule of builtinJndiLdapRule().sinks.FuncCallTaintSink) {
    it(`reports taint at ${rule.calleeType}.${rule.fsig}/${rule.argNum ?? 'any'}`, () => {
      const args =
        rule.fsig === 'search'
          ? rule.argNum === 4
            ? 'name, other, new Object[]{name}, ctls'
            : 'name, other, ctls'
          : rule.fsig === 'authenticate'
            ? 'name, other, password'
            : 'name'
      const result = invoke(`ctx.${rule.fsig}(${args});`, rule.calleeType, [0])
      assert.strictEqual(result.findings.length, 1)
      assert.strictEqual(result.findings[0].type, 'taint_flow_java_jndi_ldap_guard')
      assert.ok(result.findings[0].ruleName.includes(rule.attribute[1]))
    })
  }

  it('keeps tainted base when only filterArgs are parameterized', () => {
    const result = invoke(
      'ctx.search(name, "(uid={0})", new Object[]{other}, ctls);',
      'javax.naming.directory.DirContext',
      [0, 2]
    )
    assert.strictEqual(result.findings.length, 1)
    assert.strictEqual(result.findings[0].nd.sid, 'arg0')
  })
  it('keeps tainted filter beside an escaped DN', () => {
    const result = invoke(
      'ctx.search(Rdn.escapeValue(name), other, ctls);',
      'javax.naming.directory.DirContext',
      [0, 1]
    )
    assert.strictEqual(result.findings.length, 1)
    assert.strictEqual(result.findings[0].nd.sid, 'arg1')
  })
  it('suppresses the parameter array in the real taint hook', () => {
    assert.strictEqual(
      invoke(
        'ctx.search("dc=example", "(uid={0})", new Object[]{name}, ctls);',
        'javax.naming.directory.DirContext',
        [2]
      ).findings.length,
      0
    )
  })
  it('does not change the original call info or taint', () => {
    const result = invoke(
      'if (!name.matches("^[a-zA-Z0-9_/-]+$")) return; ctx.lookup("java:comp/env/" + name);',
      'javax.naming.Context',
      [0]
    )
    assert.strictEqual(result.findings.length, 0)
    assert.strictEqual(result.inputs[0].callArgs!.args[0].value.taint.getTags().includes('JAVA_INPUT'), true)
  })
  it('reports an unsafe lookup after a safe lookup of the same source', () => {
    const result = invoke(
      'if (!name.matches("^[a-zA-Z0-9_/-]+$")) return; ctx.lookup("java:comp/env/" + name); ctx.lookup(name);',
      'javax.naming.Context',
      [0]
    )
    assert.strictEqual(result.findings.length, 1)
  })
  it('has no per-method finding cap', () => {
    const body = Array.from({ length: 64 }, () => 'ctx.lookup(name);').join('\n')
    assert.strictEqual(invoke(body, 'javax.naming.Context', [0]).findings.length, 64)
  })
  it('does not match unrelated receivers with the same method name', () => {
    assert.strictEqual(invoke('ctx.lookup(name);', 'example.Registry', [0]).findings.length, 0)
  })
  it('handles unavailable call info conservatively', () => {
    const checker = new Checker({ newFinding: () => assert.fail('no taint without arguments') })
    const { calls } = fixture('ctx.lookup(name);')
    checker.checkByNameAndClassMatch(
      calls[0],
      { vtype: 'symbol' },
      undefined,
      {},
      { callstack: [], callsites: [] },
      {},
      {}
    )
  })
  it('has identical built-in and example rules', () => {
    const example = JSON.parse(
      fs.readFileSync(
        path.join(projectRoot, 'resource/example-rule-config/rule_config_java_jndi_ldap_guard.json'),
        'utf8'
      )
    )
    assert.deepStrictEqual(example, [builtinJndiLdapRule()])
  })
  it('registers immediately after the required checker anchor', () => {
    const entries = JSON.parse(fs.readFileSync(path.join(projectRoot, 'resource/checker/checker-config.json'), 'utf8'))
    const anchor = entries.findIndex((entry: any) => entry.checkerId === 'cobra.Command-builtIn')
    assert.strictEqual(entries[anchor + 1].checkerId, 'taint_flow_java_jndi_ldap_guard')
  })
  it('registers an opt-in pack immediately after the required pack anchor', () => {
    const entries = JSON.parse(
      fs.readFileSync(path.join(projectRoot, 'resource/checker/checker-pack-config.json'), 'utf8')
    )
    const anchor = entries.findIndex((entry: any) => entry.checkerPackId === 'taint-flow-java-default')
    assert.strictEqual(entries[anchor + 1].checkerPackId, 'taint-flow-java-jndi-ldap-guard')
    assert.ok(entries[anchor + 1].checkerIds.includes('taint_flow_java_jndi_ldap_guard'))
    for (const entry of entries.filter((entry: any) =>
      ['taint-flow-java-default', 'taint-flow-java-inner'].includes(entry.checkerPackId)
    ))
      assert.ok(!entry.checkerIds.includes('taint_flow_java_jndi_ldap_guard'))
  })
  it('loads built-in sinks and servlet sources without a rule file', () => {
    const checker = new Checker({})
    assert.strictEqual(checker.getCheckerId(), 'taint_flow_java_jndi_ldap_guard')
    assert.deepStrictEqual(
      checker.checkerRuleConfigContent.sinks.FuncCallTaintSink,
      builtinJndiLdapRule().sinks.FuncCallTaintSink
    )
    assert.strictEqual(checker.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource.length, 8)
  })

  describe('full Java project analysis', function () {
    this.timeout(30000)
    let directory: string
    let findings: any[]
    let lines: string[]
    let registrySize: number

    before(async () => {
      const savedConfig = { ...Config }
      const reportRoot = path.join(projectRoot, 'report')
      fs.mkdirSync(reportRoot, { recursive: true })
      directory = fs.mkdtempSync(path.join(reportRoot, 'java-jndi-ldap-guard-'))
      const source = `${imports}
import javax.naming.Context;
import javax.naming.InitialContext;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
public class Demo {
  private static final Set<String> ALLOWED_NAMES = Set.of("jdbc/main");
  public static void allowed(String name, Context ctx) throws Exception {
    if (!ALLOWED_NAMES.contains(name)) return;
    ctx.lookup("java:comp/env/" + name); // SAFE_ALLOWLIST
    ctx.lookup(name); // UNSAFE_ALLOWLIST_RAW
  }
  public static void main(String[] args) throws Exception {
    String name = args[0];
    Context ctx = new InitialContext();
    DirContext dir = new InitialDirContext();
    allowed(name, ctx);
    ctx.lookup(name); // UNSAFE_RAW
    ctx.lookup("java:comp/env/" + name); // UNSAFE_PREFIX
    dir.search("dc=example", name, null); // UNSAFE_FILTER
    dir.search(name, "(uid={0})", new Object[]{name}, null); // UNSAFE_BASE
    dir.search("dc=example", "(uid=" + LdapEncoder.filterEncode(name) + ")", null); // SAFE_FILTER
    dir.search("uid=" + Rdn.escapeValue(name), "(objectClass=*)", null); // SAFE_DN
    dir.search("dc=example", "(uid={0})", new Object[]{name}, null); // SAFE_PARAMETERS
    if (!name.matches("^[a-zA-Z0-9_/-]+$")) return;
    ctx.lookup("java:comp/env/" + name); // SAFE_JNDI
    ctx.lookup(name); // UNSAFE_AFTER_GUARD
  }
}`
      lines = source.split('\n')
      fs.writeFileSync(path.join(directory, 'Demo.java'), source)
      registrySize = Rules.getRules().length
      try {
        Object.assign(Config, {
          language: 'java',
          maindir: directory,
          maindirPrefix: directory,
          reportDir: reportRoot,
          entryPointMode: 'SELF_COLLECT',
          ruleConfigFile: '',
        })
        const JavaAnalyzer = require('../../src/engine/analyzer/java/common/java-analyzer')
        const analyzer = new JavaAnalyzer({
          ...Config,
          sourcePath: directory,
          uastSDKPath: path.join(projectRoot, 'deps'),
          checkerIds: [],
          checkerPackIds: ['taint-flow-java-jndi-ldap-guard'],
          printers: [],
        })
        const result = await analyzer.analyzeProject(directory)
        assert.notStrictEqual(result, false, 'Java analysis must complete')
        findings = (result.taintflow ?? []).filter((finding: any) => finding.type === 'taint_flow_java_jndi_ldap_guard')
      } finally {
        Object.assign(Config, savedConfig)
      }
    })
    after(() => {
      if (directory) {
        assert.ok(directory.startsWith(path.join(projectRoot, 'report') + path.sep))
        fs.rmSync(directory, { recursive: true, force: true })
      }
    })
    for (const marker of [
      'UNSAFE_RAW',
      'UNSAFE_PREFIX',
      'UNSAFE_FILTER',
      'UNSAFE_BASE',
      'UNSAFE_AFTER_GUARD',
      'UNSAFE_ALLOWLIST_RAW',
    ]) {
      it(`emits a source-to-sink trace for ${marker}`, () => {
        const line = lines.findIndex((text) => text.trimEnd().endsWith(`// ${marker}`)) + 1
        const matches = findings.filter((finding) => finding.node.loc.start.line === line)
        assert.ok(matches.length > 0, `missing finding on line ${line}`)
        assert.strictEqual(matches[0].trace[0].tag, 'SOURCE: ')
        assert.strictEqual(matches[0].trace[matches[0].trace.length - 1].tag, 'SINK: ')
      })
    }
    for (const marker of ['SAFE_FILTER', 'SAFE_DN', 'SAFE_PARAMETERS', 'SAFE_JNDI', 'SAFE_ALLOWLIST']) {
      it(`suppresses ${marker} during real Java analysis`, () => {
        const line = lines.findIndex((text) => text.trimEnd().endsWith(`// ${marker}`)) + 1
        assert.ok(
          !findings.some((finding) => finding.node.loc.start.line === line),
          `unexpected finding on line ${line}`
        )
      })
    }
    it('removes opt-in runtime rules after analysis', () => {
      assert.strictEqual(Rules.getRules().length, registrySize)
    })
  })
})
