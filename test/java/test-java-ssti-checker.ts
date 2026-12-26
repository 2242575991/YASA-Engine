import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { afterEach, beforeEach, describe, it } from 'mocha'
import {
  asSstiNode,
  isSstiFreemarkerSandboxed,
  isSstiLoaderSandboxed,
  isSstiTemplateNameGuarded,
  sstiArguments,
  sstiChildren,
  sstiName,
  type SstiNode,
} from '../../src/checker/taint/java/java-ssti-guards'
import type { CallInfo } from '../../src/engine/analyzer/common/call-args'
import type { JavaSstiSinkRule } from '../../src/checker/taint/java/java-ssti-checker'

const JavaSstiChecker = require('../../src/checker/taint/java/java-ssti-checker')
const { JAVA_SSTI_SINKS, JAVA_SSTI_SOURCES } = JavaSstiChecker as {
  JAVA_SSTI_SINKS: JavaSstiSinkRule[]
  JAVA_SSTI_SOURCES: Array<{ calleeType: string; fsig: string }>
}
const { Parser, LanguageType } = require('@ant-yasa/uast-parser-java-js')
const Config = require('../../src/config')
const Rules = require('../../src/checker/common/rules-basic-handler')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const IntroduceTaint = require('../../src/checker/taint/common-kit/source-util')
const { PrimitiveValue } = require('../../src/engine/analyzer/common/value/primitive')
const { ObjectValue } = require('../../src/engine/analyzer/common/value/object')
const { lodashCloneWithTag } = require('../../src/util/clone-util')

const parser = new Parser({ language: LanguageType.LANG_JAVA })
const sourcefile = __filename.replace(/\\/g, '/')
const configuration = 'Configuration cfg = new Configuration();'
const resolver = 'cfg.setNewBuiltinClassResolver(TemplateClassResolver.SAFER_RESOLVER);'
const allowed = 'final Set<String> ALLOWED_TEMPLATES = Set.of("home", "about");'

function find(root: SstiNode, predicate: (node: SstiNode) => boolean): SstiNode {
  if (predicate(root)) return root
  for (const child of sstiChildren(root)) {
    const result = findOptional(child, predicate)
    if (result) return result
  }
  throw new Error('Expected Java AST node was not found')
}

function findOptional(root: SstiNode, predicate: (node: SstiNode) => boolean): SstiNode | undefined {
  if (predicate(root)) return root
  for (const child of sstiChildren(root)) {
    const result = findOptional(child, predicate)
    if (result) return result
  }
  return undefined
}

function fixture(body: string, fields = ''): { root: SstiNode; method: SstiNode; scope: unknown } {
  const root = parser.parse(
    `class Demo { ${fields}
    void render(String tpl, String other, boolean flag) {
      String input = request.getParameter("tpl");
      ${body}
    }
  }`,
    { sourcefile }
  ) as SstiNode
  const owner = find(root, (node) => node.type === 'ClassDefinition')
  const method = find(root, (node) => node.type === 'FunctionDefinition')
  return { root, method, scope: { ast: { node: method }, parent: { ast: { node: owner } } } }
}

function processNode(root: SstiNode): SstiNode {
  return find(root, (node) => node.type === 'CallExpression' && sstiName(node.callee) === 'engine.process')
}

function nameGuard(body: string, expression = 'tpl', fields = ''): boolean {
  const { root } = fixture(`${body} engine.process(${expression}, ctx);`, fields)
  const node = processNode(root)
  return isSstiTemplateNameGuarded(root, node, sstiArguments(node)[0])
}

function sandbox(body: string, config = 'cfg'): boolean {
  const { root } = fixture(`${body} new Template("name", new StringReader(tpl), ${config});`)
  const node = find(root, (item) => item.type === 'NewExpression' && sstiName(item.callee) === 'Template')
  return isSstiFreemarkerSandboxed(root, node, sstiArguments(node)[2])
}

function value(text = 'input', tainted = false, source?: SstiNode): any {
  const result = new PrimitiveValue('', text, text, 'string')
  if (tainted) {
    IntroduceTaint.markTaintSource(result, { path: source ?? fixture('').method, kind: 'JAVA_INPUT' })
  }
  return result
}

function object(type = 'Example'): any {
  const result = new ObjectValue('', { sid: 'receiver', qid: type })
  result.rtype = { definiteType: { type: 'Identifier', name: type } }
  return result
}

function hookInfo(
  rule: Pick<JavaSstiSinkRule, 'calleeType' | 'fsig'>,
  values: unknown[],
  receiver = object(rule.calleeType)
): any {
  return {
    fclos: {
      vtype: 'fclos',
      sid: rule.fsig,
      qid: `${rule.calleeType}.${rule.fsig}`,
      property: { type: 'Identifier', name: rule.fsig },
      object: receiver,
      rtype: {
        definiteType: { type: 'Identifier', name: rule.calleeType },
        vagueType: { type: 'Identifier', name: rule.fsig },
      },
      getThisObj: () => receiver,
    },
    callInfo: {
      callArgs: { receiver, args: values.map((item, index) => ({ index, value: item, kind: 'positional' })) },
    },
  }
}

function harness(native = false): { checker: any; attempts: unknown[] } {
  const checker = new JavaSstiChecker(new ResultManager())
  const attempts: unknown[] = []
  if (!native)
    checker.buildTaintFinding = (...args: unknown[]) => {
      attempts.push(args)
      return undefined
    }
  return { checker, attempts }
}

function state(method: SstiNode): unknown {
  return { callstack: [{ vtype: 'fclos', ast: { node: method } }], callsites: [] }
}

describe('Java SSTI checker', function () {
  let previous: Record<string, unknown>
  let preprocessReady: boolean

  beforeEach(() => {
    previous = Object.fromEntries(
      [
        'analyzer',
        'language',
        'ruleConfigFile',
        'taintTraceOutputStrategy',
        'entryPointMode',
        'maindirPrefix',
        'workerCount',
      ].map((key) => [key, Config[key]])
    )
    preprocessReady = Rules.getPreprocessReady()
    Config.analyzer = 'JavaAnalyzer'
    Config.language = 'java'
    Config.ruleConfigFile = ''
    Config.taintTraceOutputStrategy = 'all'
    Rules.setPreprocessReady(true)
  })

  afterEach(() => {
    Object.assign(Config, previous)
    Rules.setPreprocessReady(preprocessReady)
  })

  describe('template-name dominance proofs on parsed Java', () => {
    const cases: Array<[string, string, boolean, string?, string?]> = [
      ['rejects a missing guard', '', false],
      ['accepts a literal template', '', true, '"home"'],
      [
        'accepts an immutable local allowlist with throw',
        `${allowed} if (!ALLOWED_TEMPLATES.contains(tpl)) throw new IllegalArgumentException();`,
        true,
      ],
      [
        'accepts an immutable class allowlist with return',
        'if (!ALLOWED_TEMPLATES.contains(tpl)) return;',
        true,
        'tpl',
        `static ${allowed}`,
      ],
      ['accepts inline Set.of validation', 'if (!Set.of("home", "about").contains(tpl)) return;', true],
      [
        'accepts a fully qualified immutable allowlist',
        'if (!java.util.Set.of("home").contains(tpl)) throw new IllegalArgumentException();',
        true,
      ],
      ['accepts a strict String.matches guard', 'if (!tpl.matches("^[a-zA-Z0-9_-]+$")) return;', true],
      [
        'accepts a strict Pattern.matches guard',
        'if (!Pattern.matches("^[a-zA-Z0-9_-]+$", tpl)) throw new IllegalArgumentException();',
        true,
      ],
      [
        'accepts fully qualified Pattern.matches',
        'if (!java.util.regex.Pattern.matches("^[A-Za-z0-9_-]+$", tpl)) return;',
        true,
      ],
      ['accepts a positive check with a rejecting else', 'if (Set.of("home").contains(tpl)) {} else return;', true],
      ['rejects a check on another variable', 'if (!Set.of("home").contains(other)) return;', false],
      ['rejects a nonterminating warning', 'if (!Set.of("home").contains(tpl)) log.warn("bad");', false],
      [
        'rejects conditional return in a rejecting branch',
        'if (!Set.of("home").contains(tpl)) { if (flag) return; }',
        false,
      ],
      ['rejects mutable or unproven allowlists', 'if (!ALLOWED_TEMPLATES.contains(tpl)) return;', false],
      ['rejects a collection containing user input', 'if (!Set.of(tpl).contains(tpl)) return;', false],
      [
        'rejects a shadowed collection factory',
        'Factory Set = factory; if (!Set.of("home").contains(tpl)) return;',
        false,
      ],
      [
        'rejects an allowlist rebound before validation',
        `${allowed} ALLOWED_TEMPLATES = otherSet; if (!ALLOWED_TEMPLATES.contains(tpl)) return;`,
        false,
      ],
      [
        'rejects a class allowlist written by another method',
        'if (!ALLOWED_TEMPLATES.contains(tpl)) return;',
        false,
        'tpl',
        `${allowed} void update() { ALLOWED_TEMPLATES = otherSet; }`,
      ],
      ['rejects a permissive regex', 'if (!tpl.matches(".*")) return;', false],
      ['rejects a regex that allows punctuation', 'if (!tpl.matches("^[a-zA-Z0-9_./-]+$")) return;', false],
      ['rejects a dynamic regex', 'if (!Pattern.matches(other, tpl)) return;', false],
      [
        'rejects a shadowed regex class',
        'Matcher Pattern = matcher; if (!Pattern.matches("^[a-zA-Z0-9_-]+$", tpl)) return;',
        false,
      ],
      ['rejects a guard after reassignment', 'if (!tpl.matches("^[a-zA-Z0-9_-]+$")) return; tpl = input;', false],
      [
        'rejects a possible reassignment on another branch',
        'if (!Set.of("home").contains(tpl)) return; if (flag) tpl = input;',
        false,
      ],
      [
        'preserves a copied validated string after the original changes',
        'if (!Set.of("home").contains(tpl)) return; String key = tpl; tpl = input;',
        true,
        'key',
      ],
      ['rejects substring replacement as validation', 'tpl = tpl.replace("${", "");', false],
      [
        'rejects an OR bypass of a positive validation',
        'if (Set.of("home").contains(tpl) || flag) {} else return;',
        false,
      ],
      [
        'accepts a rejecting disjunction of failed validations',
        'if (!Set.of("home").contains(tpl) || flag) return;',
        true,
      ],
      [
        'rejects a caught validation exception',
        'try { if (!Set.of("home").contains(tpl)) throw new IllegalArgumentException(); } catch (Exception e) {}',
        false,
      ],
      [
        'rejects a check confined to an optional branch',
        'if (flag) { if (!Set.of("home").contains(tpl)) return; }',
        false,
      ],
      [
        'rejects validation in an unrelated earlier method',
        '',
        false,
        'tpl',
        'void validate(String tpl) { if (!Set.of("home").contains(tpl)) return; }',
      ],
      [
        'accepts exhaustive static switch mapping',
        'String key; switch(tpl) { case "a": key = "home"; break; case "b": key = "about"; break; default: throw new IllegalArgumentException(); }',
        true,
        'key',
      ],
      [
        'rejects switch mapping without a default',
        'String key = input; switch(tpl) { case "a": key = "home"; break; }',
        false,
        'key',
      ],
      [
        'rejects tainted switch mapping',
        'String key; switch(tpl) { case "a": key = input; break; default: return; }',
        false,
        'key',
      ],
      [
        'rejects a default that passes through unchecked input',
        'String key = tpl; switch(tpl) { case "a": key = "home"; break; default: break; }',
        false,
        'key',
      ],
    ]
    for (const [title, body, expected, expression, fields] of cases) {
      it(title, () => assert.strictEqual(nameGuard(body, expression, fields), expected))
    }

    it('does not use a validation placed after rendering', () => {
      const { root } = fixture('engine.process(tpl, ctx); if (!Set.of("home").contains(tpl)) return;')
      assert.strictEqual(isSstiTemplateNameGuarded(root, processNode(root), sstiArguments(processNode(root))[0]), false)
    })

    it('accepts a sink only within a positively validated branch', () => {
      const { root } = fixture('if (Set.of("home").contains(tpl)) { engine.process(tpl, ctx); }')
      assert.strictEqual(isSstiTemplateNameGuarded(root, processNode(root), sstiArguments(processNode(root))[0]), true)
    })

    it('does not borrow facts from an AST without the actual sink', () => {
      const first = fixture('engine.process(tpl, ctx);')
      const second = fixture('if (!Set.of("home").contains(tpl)) return; engine.process(tpl, ctx);')
      assert.strictEqual(
        isSstiTemplateNameGuarded(second.root, processNode(first.root), sstiArguments(processNode(first.root))[0]),
        false
      )
    })

    it('does not borrow a field allowlist shadowed by a method parameter', () => {
      const root = parser.parse(
        `class Demo { ${allowed} void render(Set<String> ALLOWED_TEMPLATES, String tpl) { if (!ALLOWED_TEMPLATES.contains(tpl)) return; engine.process(tpl, ctx); } }`,
        { sourcefile }
      )
      const node = processNode(root)
      assert.strictEqual(isSstiTemplateNameGuarded(root, node, sstiArguments(node)[0]), false)
    })
  })

  describe('FreeMarker configuration identity and ordering', () => {
    const cases: Array<[string, string, boolean, string?]> = [
      ['requires an explicit resolver', configuration, false],
      ['accepts SAFER_RESOLVER', `${configuration} ${resolver}`, true],
      [
        'accepts ALLOWS_NOTHING_RESOLVER',
        `${configuration} cfg.setNewBuiltinClassResolver(TemplateClassResolver.ALLOWS_NOTHING_RESOLVER);`,
        true,
      ],
      [
        'rejects UNRESTRICTED_RESOLVER',
        `${configuration} cfg.setNewBuiltinClassResolver(TemplateClassResolver.UNRESTRICTED_RESOLVER);`,
        false,
      ],
      [
        'requires the same configuration',
        `${configuration} Configuration otherCfg = new Configuration(); otherCfg.setNewBuiltinClassResolver(TemplateClassResolver.SAFER_RESOLVER);`,
        false,
      ],
      ['tracks a configuration alias', `${configuration} Configuration alias = cfg; ${resolver}`, true, 'alias'],
      ['invalidates reassigned configurations', `${configuration} ${resolver} cfg = new Configuration();`, false],
      [
        'invalidates a relaxed resolver through an alias',
        `${configuration} ${resolver} Configuration alias = cfg; alias.setNewBuiltinClassResolver(TemplateClassResolver.UNRESTRICTED_RESOLVER);`,
        false,
      ],
      ['rejects a conditional resolver', `${configuration} if (flag) { ${resolver} }`, false],
      [
        'invalidates an optional resolver reset',
        `${configuration} ${resolver} if (flag) cfg.setNewBuiltinClassResolver(TemplateClassResolver.UNRESTRICTED_RESOLVER);`,
        false,
      ],
      ['rejects an unknown resolver value', `${configuration} cfg.setNewBuiltinClassResolver(customResolver);`, false],
      ['invalidates escaped configuration state', `${configuration} ${resolver} helper.change(cfg);`, false],
      [
        'invalidates configuration passed to an unknown constructor',
        `${configuration} ${resolver} Object wrapper = new Wrapper(cfg);`,
        false,
      ],
      [
        'rejects a lookalike resolver class',
        `${configuration} cfg.setNewBuiltinClassResolver(FakeTemplateClassResolver.SAFER_RESOLVER);`,
        false,
      ],
      [
        'rejects a shadowed resolver constant',
        `${configuration} ResolverHolder TemplateClassResolver = holder; ${resolver}`,
        false,
      ],
      [
        'does not consider later configuration',
        `${configuration} new Template("before", new StringReader(tpl), cfg); ${resolver}`,
        false,
      ],
    ]
    for (const [title, body, expected, config] of cases) {
      it(title, () => assert.strictEqual(sandbox(body, config), expected))
    }

    it('requires a sandboxed configuration linked to the exact loader', () => {
      const { root } = fixture(
        `${configuration} ${resolver} StringTemplateLoader loader = new StringTemplateLoader(); cfg.setTemplateLoader(loader); loader.putTemplate("page", tpl);`
      )
      const sink = find(root, (node) => sstiName(node.callee) === 'loader.putTemplate')
      assert.strictEqual(isSstiLoaderSandboxed(root, sink, asSstiNode(sink.callee)?.object), true)
    })

    it('rejects an unrelated sandboxed loader', () => {
      const { root } = fixture(
        `${configuration} ${resolver} StringTemplateLoader loader = new StringTemplateLoader(); StringTemplateLoader otherLoader = new StringTemplateLoader(); cfg.setTemplateLoader(otherLoader); loader.putTemplate("page", tpl);`
      )
      const sink = find(root, (node) => sstiName(node.callee) === 'loader.putTemplate')
      assert.strictEqual(isSstiLoaderSandboxed(root, sink, asSstiNode(sink.callee)?.object), false)
    })

    it('rejects a loader also attached to an unrestricted configuration', () => {
      const { root } = fixture(
        `${configuration} ${resolver} Configuration unsafe = new Configuration(); StringTemplateLoader loader = new StringTemplateLoader(); cfg.setTemplateLoader(loader); unsafe.setTemplateLoader(loader); loader.putTemplate("page", tpl);`
      )
      const sink = find(root, (node) => sstiName(node.callee) === 'loader.putTemplate')
      assert.strictEqual(isSstiLoaderSandboxed(root, sink, asSstiNode(sink.callee)?.object), false)
    })

    it('invalidates a resolver changed during sink argument evaluation', () => {
      const { root } = fixture(`${configuration} ${resolver} new Template("name", helper.relax(cfg), cfg);`)
      const node = find(root, (item) => item.type === 'NewExpression' && sstiName(item.callee) === 'Template')
      assert.strictEqual(isSstiFreemarkerSandboxed(root, node, sstiArguments(node)[2]), false)
    })

    it('rejects a loader whose configuration association escapes to a helper', () => {
      const { root } = fixture(
        `${configuration} ${resolver} StringTemplateLoader loader = new StringTemplateLoader(); cfg.setTemplateLoader(loader); helper.attach(loader); loader.putTemplate("page", tpl);`
      )
      const sink = find(root, (node) => sstiName(node.callee) === 'loader.putTemplate')
      assert.strictEqual(isSstiLoaderSandboxed(root, sink, asSstiNode(sink.callee)?.object), false)
    })
  })

  describe('native sink matching and taint selection', () => {
    for (const rule of JAVA_SSTI_SINKS.filter((item) => item.sstiKind !== 'freemarker-process')) {
      it(`reports tainted template input to ${rule.calleeType}.${rule.fsig}`, () => {
        const { checker, attempts } = harness()
        const index = Number(rule.args[0])
        const args = Array.from({ length: Math.max(index + 1, 4) }, (_, position) =>
          position === index ? 'tpl' : 'ctx'
        ).join(', ')
        const code = rule.fsig === 'Template' ? `new Template(${args});` : `engine.${rule.fsig}(${args});`
        const { root, scope, method } = fixture(code)
        const node = find(
          root,
          (item) =>
            item.type === (rule.fsig === 'Template' ? 'NewExpression' : 'CallExpression') &&
            sstiName(item.callee).endsWith(rule.fsig)
        )
        const values = sstiArguments(node).map((_, position) => value(`arg${position}`, position === index, method))
        const info = hookInfo(rule, values)
        checker.checkByNameAndClassMatch(node, info.fclos, info.callInfo, scope, state(method), info, {})
        assert.strictEqual(attempts.length, 1)
      })
    }

    for (const rule of JAVA_SSTI_SINKS.filter((item) => item.sstiKind !== 'freemarker-process')) {
      it(`ignores model-only input to ${rule.calleeType}.${rule.fsig}`, () => {
        const { checker, attempts } = harness()
        const index = Number(rule.args[0])
        const args = Array.from({ length: Math.max(index + 1, 4) }, (_, position) =>
          position === index ? '"home"' : 'model'
        ).join(', ')
        const { root, scope, method } = fixture(
          rule.fsig === 'Template' ? `new Template(${args});` : `engine.${rule.fsig}(${args});`
        )
        const node = find(
          root,
          (item) =>
            item.type === (rule.fsig === 'Template' ? 'NewExpression' : 'CallExpression') &&
            sstiName(item.callee).endsWith(rule.fsig)
        )
        const values = sstiArguments(node).map((_, position) => value(`arg${position}`, position !== index, method))
        const info = hookInfo(rule, values)
        checker.checkByNameAndClassMatch(node, info.fclos, info.callInfo, scope, state(method), info, {})
        assert.strictEqual(attempts.length, 0)
      })
    }

    it('does not match a same-named method on an unrelated receiver', () => {
      const { checker, attempts } = harness()
      const { root, scope, method } = fixture('engine.process(tpl, ctx);')
      const node = processNode(root)
      const info = hookInfo({ calleeType: 'example.OtherEngine', fsig: 'process' }, [
        value('tpl', true, method),
        value(),
      ])
      checker.triggerAtFunctionCallBefore({}, scope, node, state(method), info)
      assert.strictEqual(attempts.length, 0)
    })

    it('applies name guards at the checker hook', () => {
      const { checker, attempts } = harness()
      const { root, scope, method } = fixture('if (!Set.of("home").contains(tpl)) return; engine.process(tpl, ctx);')
      const node = processNode(root)
      const info = hookInfo({ calleeType: 'org.thymeleaf.TemplateEngine', fsig: 'process' }, [
        value('tpl', true, method),
        value(),
      ])
      checker.triggerAtFunctionCallBefore({}, scope, node, state(method), info)
      assert.strictEqual(attempts.length, 0)
    })

    for (const rule of JAVA_SSTI_SINKS.filter((item) => item.sstiKind === 'inline')) {
      it(`does not use a name guard for inline ${rule.calleeType}.${rule.fsig}`, () => {
        const { checker, attempts } = harness()
        const index = Number(rule.args[0])
        const args = Array.from({ length: Math.max(index + 1, 2) }, (_, position) =>
          position === index ? 'tpl' : 'ctx'
        ).join(', ')
        const { root, scope, method } = fixture(
          `if (!tpl.matches("^[a-zA-Z0-9_-]+$")) return; engine.${rule.fsig}(${args});`
        )
        const node = find(root, (item) => sstiName(item.callee) === `engine.${rule.fsig}`)
        const info = hookInfo(
          rule,
          sstiArguments(node).map((_, position) => value(`arg${position}`, position === index, method))
        )
        checker.triggerAtFunctionCallBefore({}, scope, node, state(method), info)
        assert.strictEqual(attempts.length, 1)
      })
    }

    it('reports a native finding with JAVA_INPUT source and CWE-1336 sink', () => {
      const { checker } = harness(true)
      const { root, scope, method } = fixture('engine.process(tpl, ctx);')
      const source = find(root, (item) => sstiName(item.callee) === 'request.getParameter')
      const info = hookInfo({ calleeType: 'org.thymeleaf.TemplateEngine', fsig: 'process' }, [
        value('tpl', true, source),
        value(),
      ])
      checker.triggerAtFunctionCallBefore({}, scope, processNode(root), state(method), info)
      const findings = checker.resultManager.getFindings().taintflow ?? []
      assert.strictEqual(findings.length, 1)
      assert.strictEqual(findings[0].type, 'taint_flow_java_ssti')
      assert.strictEqual(findings[0].trace[0].tag, 'SOURCE: ')
      assert.strictEqual(findings[0].trace[findings[0].trace.length - 1].tag, 'SINK: ')
      assert.ok(findings[0].ruleName.includes('CWE-1336'))
    })
  })

  describe('FreeMarker source provenance', () => {
    it('tracks StringReader through construction and process without model taint', () => {
      const { checker, attempts } = harness()
      const { root, scope, method } = fixture(
        `${configuration} Template page = new Template("name", new StringReader(tpl), cfg); page.process(model, writer);`
      )
      const readerNode = find(root, (node) => node.type === 'NewExpression' && sstiName(node.callee) === 'StringReader')
      const templateNode = find(root, (node) => node.type === 'NewExpression' && sstiName(node.callee) === 'Template')
      const process = find(root, (node) => sstiName(node.callee) === 'page.process')
      const reader = object('java.io.StringReader')
      const page = object('freemarker.template.Template')
      const source = value('tpl', true, method)
      checker.triggerAtNewExprAfter({}, scope, readerNode, state(method), {
        ...hookInfo({ calleeType: 'java.io.StringReader', fsig: 'StringReader' }, [source]),
        ret: reader,
      })
      checker.triggerAtNewExprAfter({}, scope, templateNode, state(method), {
        ...hookInfo(JAVA_SSTI_SINKS[0], [value('name'), reader, object('freemarker.template.Configuration')]),
        ret: page,
      })
      assert.strictEqual(attempts.length, 1)
      checker.triggerAtFunctionCallBefore(
        {},
        scope,
        process,
        state(method),
        hookInfo(JAVA_SSTI_SINKS[2], [value('model'), value('writer')], lodashCloneWithTag(page))
      )
      assert.strictEqual(attempts.length, 2)
      assert.strictEqual((attempts[1] as unknown[])[3], source)
    })

    it('does not report a constant FreeMarker template with tainted model entries', () => {
      const { checker, attempts } = harness()
      const { root, scope, method } = fixture(
        `${configuration} Template page = new Template("name", "Hello", cfg); model.put("user", tpl); page.process(model, writer);`
      )
      const page = object('freemarker.template.Template')
      const templateNode = find(root, (node) => node.type === 'NewExpression' && sstiName(node.callee) === 'Template')
      checker.triggerAtNewExprAfter({}, scope, templateNode, state(method), {
        ...hookInfo(JAVA_SSTI_SINKS[0], [value('name'), value('Hello'), object('freemarker.template.Configuration')]),
        ret: page,
      })
      const model = object('java.util.Map')
      model.setMisc('buffer', [value('tpl', true, method)])
      checker.triggerAtFunctionCallBefore(
        {},
        scope,
        find(root, (node) => sstiName(node.callee) === 'page.process'),
        state(method),
        hookInfo(JAVA_SSTI_SINKS[2], [model, value()], page)
      )
      assert.strictEqual(attempts.length, 0)
    })

    it('suppresses both construction and processing with the proven resolver', () => {
      const { checker, attempts } = harness()
      const { root, scope, method } = fixture(
        `${configuration} ${resolver} Template page = new Template("name", tpl, cfg); page.process(model, writer);`
      )
      const page = object('freemarker.template.Template')
      checker.triggerAtNewExprAfter(
        {},
        scope,
        find(root, (node) => node.type === 'NewExpression' && sstiName(node.callee) === 'Template'),
        state(method),
        {
          ...hookInfo(JAVA_SSTI_SINKS[0], [
            value('name'),
            value('tpl', true, method),
            object('freemarker.template.Configuration'),
          ]),
          ret: page,
        }
      )
      checker.triggerAtFunctionCallBefore(
        {},
        scope,
        find(root, (node) => sstiName(node.callee) === 'page.process'),
        state(method),
        hookInfo(JAVA_SSTI_SINKS[2], [value(), value()], page)
      )
      assert.strictEqual(attempts.length, 0)
    })

    it('tracks putTemplate via the linked Configuration.getTemplate', () => {
      const { checker, attempts } = harness()
      const { root, scope, method } = fixture(
        `${configuration} StringTemplateLoader loader = new StringTemplateLoader(); loader.putTemplate("page", tpl); cfg.setTemplateLoader(loader); Template page = cfg.getTemplate("page"); page.process(model, writer);`
      )
      const loader = object('freemarker.cache.StringTemplateLoader')
      const cfg = object('freemarker.template.Configuration')
      const page = object('freemarker.template.Template')
      const put = find(root, (node) => sstiName(node.callee) === 'loader.putTemplate')
      const putInfo = hookInfo(JAVA_SSTI_SINKS[1], [value('page'), value('tpl', true, method)], loader)
      checker.triggerAtFunctionCallBefore({}, scope, put, state(method), putInfo)
      checker.triggerAtFunctionCallAfter({}, scope, put, state(method), putInfo)
      const bind = find(root, (node) => sstiName(node.callee) === 'cfg.setTemplateLoader')
      checker.triggerAtFunctionCallAfter(
        {},
        scope,
        bind,
        state(method),
        hookInfo({ calleeType: 'freemarker.template.Configuration', fsig: 'setTemplateLoader' }, [loader], cfg)
      )
      const load = find(root, (node) => sstiName(node.callee) === 'cfg.getTemplate')
      checker.triggerAtFunctionCallAfter({}, scope, load, state(method), {
        ...hookInfo({ calleeType: 'freemarker.template.Configuration', fsig: 'getTemplate' }, [value('page')], cfg),
        ret: page,
      })
      checker.triggerAtFunctionCallBefore(
        {},
        scope,
        find(root, (node) => sstiName(node.callee) === 'page.process'),
        state(method),
        hookInfo(JAVA_SSTI_SINKS[2], [value(), value()], page)
      )
      assert.strictEqual(attempts.length, 2)
    })

    it('supports legacy constructor hook arguments', () => {
      const { checker, attempts } = harness()
      const { root, scope, method } = fixture('new Template("name", tpl, cfg);')
      const info = hookInfo(JAVA_SSTI_SINKS[0], [])
      delete info.callInfo
      info.argvalues = [value('name'), value('tpl', true, method), object()]
      info.ret = object('freemarker.template.Template')
      checker.triggerAtNewExprAfter(
        {},
        scope,
        find(root, (node) => node.type === 'NewExpression' && sstiName(node.callee) === 'Template'),
        state(method),
        info
      )
      assert.strictEqual(attempts.length, 1)
    })
  })

  describe('configuration and isolation', () => {
    it('exposes fallback sinks to this analyzer pruning inventory and restores it', () => {
      const { checker } = harness()
      checker.prepareEntryPoints = () => {}
      const originalSink = { fsig: 'unrelated' }
      const originalSinks = () => [originalSink]
      const originalSources = (): [unknown[], unknown[]] => [[], []]
      const analyzer = { topScope: {}, entryPoints: [], loadAllSink: originalSinks, loadAllSource: originalSources }
      const registry = [...Rules.getRules()]
      checker.triggerAtStartOfAnalyze(analyzer, null, null, null, null)
      assert.strictEqual(analyzer.loadAllSink()[0], originalSink)
      assert.strictEqual(analyzer.loadAllSink().length, 1 + JAVA_SSTI_SINKS.length)
      assert.strictEqual(analyzer.loadAllSource()[0].length, JAVA_SSTI_SOURCES.length)
      assert.deepStrictEqual(Rules.getRules(), registry)
      checker.triggerAtEndOfAnalyze(analyzer)
      assert.strictEqual(analyzer.loadAllSink, originalSinks)
      assert.strictEqual(analyzer.loadAllSource, originalSources)
    })

    it('registers only in the opt-in pack at the required anchors', () => {
      const configs = JSON.parse(
        fs.readFileSync(path.resolve(__dirname, '../../resource/checker/checker-config.json'), 'utf8')
      )
      const packs = JSON.parse(
        fs.readFileSync(path.resolve(__dirname, '../../resource/checker/checker-pack-config.json'), 'utf8')
      )
      assert.strictEqual(
        configs[configs.findIndex((item: any) => item.checkerId === 'antql_hasflow') + 1].checkerId,
        'taint_flow_java_ssti'
      )
      assert.strictEqual(
        packs[packs.findIndex((item: any) => item.checkerPackId === 'taint-flow-golang-cli') + 1].checkerPackId,
        'taint-flow-java-ssti'
      )
      assert.deepStrictEqual(
        packs
          .filter((item: any) => item.checkerIds.includes('taint_flow_java_ssti'))
          .map((item: any) => item.checkerPackId),
        ['taint-flow-java-ssti']
      )
    })

    it('keeps the example rules and independent fallback in agreement', () => {
      const [example] = JSON.parse(
        fs.readFileSync(
          path.resolve(__dirname, '../../resource/example-rule-config/rule_config_java_ssti.json'),
          'utf8'
        )
      )
      assert.deepStrictEqual(example.sinks.FuncCallTaintSink, JAVA_SSTI_SINKS)
      assert.deepStrictEqual(example.sources.FuncCallReturnValueTaintSource, JAVA_SSTI_SOURCES)
      assert.strictEqual(new JavaSstiChecker(new ResultManager()).getCheckerId(), 'taint_flow_java_ssti')
    })

    for (const type of ['javax.servlet.http.HttpServletRequest', 'jakarta.servlet.http.HttpServletRequest']) {
      it(`marks ${type}.getParameter without an external rule file`, () => {
        const { checker } = harness()
        const { root, scope, method } = fixture('')
        const node = find(root, (item) => sstiName(item.callee) === 'request.getParameter')
        const ret = value('request-result')
        checker.triggerAtFunctionCallAfter({}, scope, node, state(method), {
          ...hookInfo({ calleeType: type, fsig: 'getParameter' }, [value('tpl')]),
          ret,
        })
        assert.strictEqual(ret.taint.getTags().includes('JAVA_INPUT'), true)
      })
    }

    it('preserves custom sink rules and their explicit arguments', () => {
      const { checker, attempts } = harness()
      checker.checkerRuleConfigContent.sinks = {
        FuncCallTaintSink: [
          { calleeType: 'example.Wrapper', fsig: 'render', args: ['1'], attribute: 'JavaSSTI:CWE-1336' },
        ],
      }
      const { root, scope, method } = fixture('engine.render(ctx, tpl);')
      const node = find(root, (item) => sstiName(item.callee) === 'engine.render')
      checker.triggerAtFunctionCallBefore(
        {},
        scope,
        node,
        state(method),
        hookInfo({ calleeType: 'example.Wrapper', fsig: 'render' }, [value(), value('tpl', true, method)])
      )
      assert.strictEqual(attempts.length, 1)
    })

    it('does not run Java sink hooks for another language', () => {
      const { checker, attempts } = harness()
      const { root, scope, method } = fixture('engine.process(tpl, ctx);')
      Config.analyzer = 'JavaScriptAnalyzer'
      checker.triggerAtFunctionCallBefore(
        {},
        scope,
        processNode(root),
        state(method),
        hookInfo({ calleeType: 'org.thymeleaf.TemplateEngine', fsig: 'process' }, [value('tpl', true, method), value()])
      )
      assert.strictEqual(attempts.length, 0)
    })

    it('does not retain a nodehash-based guard decision between calls', () => {
      const { checker, attempts } = harness()
      const { root, scope, method } = fixture('engine.process(tpl, ctx);')
      const node = processNode(root)
      node._meta = { nodehash: 'same-call' }
      const info = hookInfo({ calleeType: 'org.thymeleaf.TemplateEngine', fsig: 'process' }, [
        value('tpl', true, method),
        value(),
      ])
      checker.triggerAtFunctionCallBefore({}, scope, node, state(method), info)
      const guard = find(
        fixture('if (!Set.of("home").contains(tpl)) return;').method,
        (item) => item.type === 'IfStatement'
      )
      const body = asSstiNode(method.body)!.body as SstiNode[]
      body.splice(1, 0, guard)
      checker.triggerAtFunctionCallBefore({}, scope, node, state(method), info)
      assert.strictEqual(attempts.length, 1)
      body.splice(1, 1)
      checker.triggerAtFunctionCallBefore({}, scope, node, state(method), info)
      assert.strictEqual(attempts.length, 2)
    })
  })

  describe('real Java analyzer integration', () => {
    it('runs parsed Java source through type resolution, hooks, provenance and native findings', async function () {
      this.timeout(30000)
      const JavaAnalyzer = require('../../src/engine/analyzer/java/common/java-analyzer')
      const temporary = fs.mkdtempSync(path.resolve(__dirname, '.java-ssti-'))
      try {
        Config.maindirPrefix = temporary
        Config.workerCount = 0
        Rules.setPreprocessReady(false)
        fs.writeFileSync(
          path.join(temporary, 'Demo.java'),
          `package demo;
          import javax.servlet.http.HttpServletRequest;
          import org.thymeleaf.TemplateEngine;
          import freemarker.template.Template;
          import freemarker.template.Configuration;
          import freemarker.core.TemplateClassResolver;
          import freemarker.cache.StringTemplateLoader;
          import java.io.StringReader;
          import java.util.Set;
          import com.hubspot.jinjava.Jinjava;
          class Demo {
            void unsafeName(HttpServletRequest request) {
              String tpl = request.getParameter("tpl");
              TemplateEngine engine = new TemplateEngine();
              engine.process(tpl, null);
            }
            void guardedName(HttpServletRequest request) {
              String tpl = request.getParameter("tpl");
              if (!Set.of("home", "about").contains(tpl)) return;
              TemplateEngine engine = new TemplateEngine();
              engine.process(tpl, null);
            }
            void modelOnly(HttpServletRequest request) {
              String user = request.getParameter("user");
              TemplateEngine engine = new TemplateEngine();
              engine.process("home", user);
            }
            void freemarkerSource(HttpServletRequest request) {
              String tpl = request.getParameter("tpl");
              Configuration cfg = new Configuration();
              Template page = new Template("name", new StringReader(tpl), cfg);
              page.process(null, null);
            }
            void freemarkerResolver(HttpServletRequest request) {
              String tpl = request.getParameter("tpl");
              Configuration cfg = new Configuration();
              cfg.setNewBuiltinClassResolver(TemplateClassResolver.SAFER_RESOLVER);
              Template page = new Template("name", new StringReader(tpl), cfg);
              page.process(null, null);
            }
            void loaderSource(HttpServletRequest request) {
              String tpl = request.getParameter("tpl");
              Configuration cfg = new Configuration();
              StringTemplateLoader loader = new StringTemplateLoader();
              loader.putTemplate("page", tpl);
              cfg.setTemplateLoader(loader);
              Template page = cfg.getTemplate("page");
              page.process(null, null);
            }
            void inlineContent(HttpServletRequest request) {
              String tpl = request.getParameter("tpl");
              if (!tpl.matches("^[a-zA-Z0-9_-]+$")) return;
              Jinjava engine = new Jinjava();
              engine.render(tpl, null);
            }
            void ineffectiveReplacement(HttpServletRequest request) {
              String tpl = request.getParameter("tpl");
              tpl = tpl.replace("\u0024{", "");
              TemplateEngine engine = new TemplateEngine();
              engine.process(tpl, null);
            }
            void strictKey(HttpServletRequest request) {
              String tpl = request.getParameter("tpl");
              if (!tpl.matches("^[a-zA-Z0-9_-]+$")) return;
              TemplateEngine engine = new TemplateEngine();
              engine.process(tpl, null);
            }
            void loaderResolver(HttpServletRequest request) {
              String tpl = request.getParameter("tpl");
              Configuration cfg = new Configuration();
              cfg.setNewBuiltinClassResolver(TemplateClassResolver.ALLOWS_NOTHING_RESOLVER);
              StringTemplateLoader loader = new StringTemplateLoader();
              cfg.setTemplateLoader(loader);
              loader.putTemplate("page", tpl);
              Template page = cfg.getTemplate("page");
              page.process(null, null);
            }
            void reassignedConfiguration(HttpServletRequest request) {
              String tpl = request.getParameter("tpl");
              Configuration cfg = new Configuration();
              Template page = new Template("name", new StringReader(tpl), cfg);
              cfg = new Configuration();
              cfg.setNewBuiltinClassResolver(TemplateClassResolver.SAFER_RESOLVER);
              page.process(null, null);
            }
            void relaxedAfterConstruction(HttpServletRequest request) {
              String tpl = request.getParameter("tpl");
              Configuration cfg = new Configuration();
              cfg.setNewBuiltinClassResolver(TemplateClassResolver.SAFER_RESOLVER);
              Template page = new Template("name", new StringReader(tpl), cfg);
              cfg.setNewBuiltinClassResolver(TemplateClassResolver.UNRESTRICTED_RESOLVER);
              page.process(null, null);
            }
            void manyDistinctSinks(HttpServletRequest request) {
              TemplateEngine engine = new TemplateEngine();
              ${Array.from({ length: 12 }, (_, index) => `String tpl${index} = request.getParameter("tpl${index}");\nengine.process(tpl${index}, null);`).join('\n')}
            }
          }`
        )
        const analyzer = new JavaAnalyzer({
          language: 'java',
          sourcePath: temporary,
          checkerIds: [],
          checkerPackIds: ['taint-flow-java-ssti'],
          printers: [],
        })
        await analyzer.preProcess(temporary)
        analyzer.typeResolver.resolve(analyzer)
        Rules.setPreprocessReady(true)
        const cases: Array<[string, number]> = [
          ['unsafeName', 1],
          ['guardedName', 0],
          ['modelOnly', 0],
          ['freemarkerSource', 2],
          ['freemarkerResolver', 0],
          ['loaderSource', 2],
          ['inlineContent', 1],
          ['ineffectiveReplacement', 1],
          ['strictKey', 0],
          ['loaderResolver', 0],
          ['manyDistinctSinks', 12],
          ['reassignedConfiguration', 2],
          ['relaxedAfterConstruction', 1],
        ]
        for (const [methodName, expected] of cases) {
          analyzer.checkerManager.resultManager.clearFindings()
          const scope = analyzer.funcSymbolTable[`demo.Demo.${methodName}`]
          assert.ok(scope, methodName)
          const executionState = analyzer.initState(scope)
          Object.assign(executionState, { callstack: [scope], nodeScope: scope, nodeScopeAst: scope.ast.node })
          for (const statement of scope.ast.node.body.body)
            analyzer.processInstruction(scope, statement, executionState)
          const findings = analyzer.checkerManager.resultManager.getFindings().taintflow ?? []
          assert.strictEqual(findings.length, expected, methodName)
          for (const finding of findings) assert.strictEqual(finding.type, 'taint_flow_java_ssti')
        }
      } finally {
        fs.rmSync(temporary, { recursive: true, force: true })
      }
    })
  })
})
